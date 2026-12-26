#!/usr/bin/env python3
"""
metaprob.py - read-only deep metadata / container forensics for media files.

Built for Termux (also runs on Linux/macOS/Windows). It never modifies the
evidence file: every operation opens it read-only and the tool re-verifies the
hash at the end of an analysis so you can prove nothing changed.

What it does that `ffprobe` alone does not:
  * walks the ISO-BMFF box tree (MP4/MOV/M4A/3GP/HEIC) byte by byte, with offsets
  * walks the EBML tree (MKV/WebM) with offsets, including unknown-size streams
  * parses JPEG EXIF IFD0/Exif/GPS/Interop/IFD1, XMP, IPTC-IIM, ICC, comments
  * parses PNG chunks and verifies every CRC, plus eXIf/tEXt/zTXt/iTXt
  * normalises every timestamp to UTC and IST and flags contradictions
  * writes a Markdown + HTML case report

Usage:
    python3 metaprob.py                    # interactive menu
    python3 metaprob.py clip.mp4           # analyse, print to terminal
    python3 metaprob.py clip.mp4 -o out/   # also write .md + .html
    python3 metaprob.py clip.mp4 --case CASE-2026-014 --analyst "Your Name"
    python3 metaprob.py --version

Requires: Python 3.10+. Optional: ffprobe, exiftool, mediainfo (auto-detected).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import math
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.10"
BUILD = "2026-12-26 10:30 IST"

IST = dt.timezone(dt.timedelta(hours=5, minutes=30))
MAC_EPOCH = dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)   # QuickTime/MP4
EBML_EPOCH = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)  # Matroska DateUTC

MAX_TREE_NODES = 4000
MAX_CLUSTER_NODES = 20      # cluster nodes kept in the tree; the rest are counted
MAX_VALUE_SHOWN = 400
MAX_TREE_DEPTH = 8
MAX_DECOMP_BYTES = 1024 * 1024  # 1 MiB cap against PNG zTXt/iTXt zip bombs

# --------------------------------------------------------------------------- #
# colour
# --------------------------------------------------------------------------- #

class C:
    on = getattr(sys.stdout, "isatty", lambda: False)() and os.environ.get("TERM") not in ("dumb", "", None)

    @classmethod
    def w(cls, code, s):
        return f"\033[{code}m{s}\033[0m" if cls.on else s

    @classmethod
    def bold(cls, s):  return cls.w("1", s)
    @classmethod
    def dim(cls, s):   return cls.w("2", s)
    @classmethod
    def red(cls, s):   return cls.w("31;1", s)
    @classmethod
    def yellow(cls, s):return cls.w("33", s)
    @classmethod
    def green(cls, s): return cls.w("32", s)
    @classmethod
    def cyan(cls, s):  return cls.w("36", s)


class FileWindow:
    """Read-only random access over a file, for filesystems that refuse mmap.

    Android's emulated storage (/storage/emulated/0) commonly fails mmap with
    ENODEV, which used to disable every parser. Slices return bytes and single
    indexes return int, so the parsers cannot tell this from an mmap.
    """

    def __init__(self, path):
        self._f = open(path, "rb")
        self.size = os.fstat(self._f.fileno()).st_size

    def __len__(self):
        return self.size

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(self.size)
            if step in (1, None):
                n = max(0, stop - start)
                if n == 0:
                    return b""
                self._f.seek(start)
                return self._f.read(n)
            idx = range(start, stop, step)
            if not idx:
                return b""
            lo, hi = min(idx), max(idx) + 1
            self._f.seek(lo)
            buf = self._f.read(hi - lo)
            return buf[slice(start - lo, stop - lo, step)]
        if key < 0:
            key += self.size
        if key < 0 or key >= self.size:
            raise IndexError("index out of range")
        self._f.seek(key)
        b = self._f.read(1)
        if not b:
            raise IndexError("index out of range")
        return b[0]

    def close(self):
        try:
            self._f.close()
        except OSError:
            pass


def clear_screen():
    if C.on:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


# --------------------------------------------------------------------------- #
# data model
# --------------------------------------------------------------------------- #

@dataclass
class Tag:
    group: str
    name: str
    value: str
    offset: int | None = None
    note: str = ""


@dataclass
class Node:
    depth: int
    offset: int
    size: int
    label: str
    detail: str = ""


@dataclass
class Anomaly:
    severity: str      # HIGH / MEDIUM / LOW / INFO
    title: str
    detail: str


@dataclass
class Analysis:
    path: Path
    data: bytes | mmap.mmap | FileWindow | None = None
    size: int = 0
    hashes: dict = field(default_factory=dict)
    tags: list = field(default_factory=list)
    tree: list = field(default_factory=list)
    anomalies: list = field(default_factory=list)
    streams: dict = field(default_factory=dict)
    chapters: list = field(default_factory=list)
    exiftool: list = field(default_factory=list)
    mediainfo: dict = field(default_factory=dict)
    container: str = "unknown"
    warnings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    started: dt.datetime = field(default_factory=lambda: dt.datetime.now(IST))
    tools: dict = field(default_factory=dict)
    parsed: bool = False        # did the container parser run to completion?
    truncated: bool = False     # parser stopped early on a partial/corrupt file
    mdta_keys: list = field(default_factory=list)   # QuickTime metadata key names
    ts_scale: int = 1_000_000
    _seen_offsets: set = field(default_factory=set)

    # -- helpers ----------------------------------------------------------- #
    def add(self, group, name, value, offset=None, note=""):
        if value is None:
            return
        self.tags.append(Tag(group, str(name), str(value), offset, note))

    def flag(self, severity, title, detail):
        self.anomalies.append(Anomaly(severity, title, detail))

    def warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def find(self, name_substr):
        low = name_substr.lower()
        return [t for t in self.tags if low in t.name.lower()]

    def get(self, name_substr, group=None):
        low = name_substr.lower()
        for t in self.tags:                      # exact match wins
            if t.name.lower() == low and (group is None or t.group == group):
                return t.value
        for t in self.tags:                      # then substring
            if low in t.name.lower() and (group is None or t.group == group):
                return t.value
        return None


# --------------------------------------------------------------------------- #
# formatting helpers
# --------------------------------------------------------------------------- #

def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024.0


def fmt_utc(d):
    if d is None:
        return "unset"
    return d.strftime("%Y-%m-%d %H:%M:%S UTC")


def fmt_ist(d):
    if d is None:
        return "-"
    return d.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST")


_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def safe_text(s):
    """Make a value safe to write into a plain-text report."""
    s = str(s)
    if _CTRL_CHARS.search(s) is None:
        return s
    return _CTRL_CHARS.sub(lambda m: "\\x%02x" % ord(m.group()), s)


def clip(s, n=MAX_VALUE_SHOWN):
    s = safe_text(s)
    return s if len(s) <= n else s[:n] + f"... [+{len(s) - n} chars]"


def printable(b):
    """hex + ascii preview of a byte run"""
    b = bytes(b)
    head = b[:48]
    hexs = head.hex()
    asc = "".join(chr(c) if 32 <= c < 127 else "." for c in head)
    tail = "" if len(b) <= 48 else f" ... ({len(b)} bytes total)"
    return f"{hexs}  |{asc}|{tail}"


def safe_zlib_decompress(raw, max_bytes=MAX_DECOMP_BYTES):
    """Decompress zlib data with a strict output cap against zip bombs."""
    dobj = zlib.decompressobj()
    out = dobj.decompress(raw, max_bytes)
    if dobj.unconsumed_tail:
        raise ValueError(f"decompressed payload exceeds {max_bytes:,} byte cap")
    out += dobj.flush()
    return out


def from_mac(secs):
    if not secs:
        return None
    try:
        return MAC_EPOCH + dt.timedelta(seconds=float(secs))
    except (OverflowError, ValueError):
        return None


def from_ebml_date(ns100):
    if not ns100:
        return None
    try:
        # Matroska DateUTC is nanoseconds since 2001-01-01; /1000 gives us
        return EBML_EPOCH + dt.timedelta(microseconds=float(ns100) / 1000.0)
    except (OverflowError, ValueError):
        return None


def parse_iso_dt(s, default_tz=dt.timezone.utc):
    """Best-effort parse of an EXIF/XMP/ISO timestamp into aware UTC datetime."""
    if not s:
        return None
    s = str(s).strip().strip("\x00")
    if s.endswith(" IST"):
        s = s[:-4].strip()
        default_tz = IST
    else:
        s = re.sub(r"\s*(UTC|GMT)\s*$", "", s).strip()
    if not s:
        return None

    # Normalise EXIF colon-separated dates: "2026:12:16 13:50:00" -> "2026-12-16 13:50:00"
    norm = re.sub(r"^(\d{4}):(\d{2}):(\d{2})", r"\1-\2-\3", s)
    if norm.endswith(("Z", "z")):
        norm = norm[:-1] + "+00:00"
    # Trim fractional seconds beyond 6 digits (nanoseconds) before timezone
    norm = re.sub(r"(\.\d{6})\d+", r"\1", norm)

    try:
        d = dt.datetime.fromisoformat(norm)
        if d.tzinfo is None:
            return d.replace(tzinfo=default_tz).astimezone(dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S%z", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            d = dt.datetime.strptime(norm, fmt)
            if d.tzinfo is None:
                return d.replace(tzinfo=default_tz).astimezone(dt.timezone.utc)
            return d.astimezone(dt.timezone.utc)
        except ValueError:
            continue
    return None


def parse_tz_offset(s):
    """Parse EXIF OffsetTime strings like '+05:30', '-0400', 'Z' into tzinfo."""
    if not s:
        return None
    s = str(s).strip().strip("\x00")
    if s.upper() == "Z":
        return dt.timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", s)
    if not m:
        return None
    sign = 1 if m.group(1) == "+" else -1
    hh, mm = int(m.group(2)), int(m.group(3))
    if hh > 23 or mm > 59:
        return None
    return dt.timezone(dt.timedelta(hours=sign * hh, minutes=sign * mm))


# --------------------------------------------------------------------------- #
# tag name tables
# --------------------------------------------------------------------------- #

EXIF_TAGS = {
    0x00FE: "NewSubfileType", 0x00FF: "SubfileType", 0x0100: "ImageWidth",
    0x0101: "ImageLength", 0x0102: "BitsPerSample", 0x0103: "Compression",
    0x0106: "PhotometricInterpretation", 0x010E: "ImageDescription",
    0x010F: "Make", 0x0110: "Model", 0x0111: "StripOffsets",
    0x0112: "Orientation", 0x0115: "SamplesPerPixel", 0x0116: "RowsPerStrip",
    0x0117: "StripByteCounts", 0x011A: "XResolution", 0x011B: "YResolution",
    0x011C: "PlanarConfiguration", 0x0128: "ResolutionUnit",
    0x012D: "TransferFunction", 0x0131: "Software", 0x0132: "DateTime",
    0x013B: "Artist", 0x013E: "WhitePoint", 0x013F: "PrimaryChromaticities",
    0x0201: "JPEGInterchangeFormat", 0x0202: "JPEGInterchangeFormatLength",
    0x0211: "YCbCrCoefficients", 0x0212: "YCbCrSubSampling",
    0x0213: "YCbCrPositioning", 0x0214: "ReferenceBlackWhite",
    0x02BC: "XMLPacket", 0x4746: "Rating", 0x4749: "RatingPercent",
    0x8298: "Copyright", 0x8769: "ExifIFDPointer", 0x8825: "GPSInfoIFDPointer",
    0x9C9B: "XPTitle", 0x9C9C: "XPComment", 0x9C9D: "XPAuthor",
    0x9C9E: "XPKeywords", 0x9C9F: "XPSubject",
    0xC4A5: "PrintImageMatching", 0xEA1C: "Padding",
    # Exif IFD
    0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram",
    0x8824: "SpectralSensitivity", 0x8827: "ISOSpeedRatings",
    0x8828: "OECF", 0x8830: "SensitivityType", 0x8831: "StandardOutputSensitivity",
    0x8832: "RecommendedExposureIndex", 0x8833: "ISOSpeed",
    0x9000: "ExifVersion", 0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized", 0x9010: "OffsetTime", 0x9011: "OffsetTimeOriginal",
    0x9012: "OffsetTimeDigitized", 0x9101: "ComponentsConfiguration",
    0x9102: "CompressedBitsPerPixel", 0x9201: "ShutterSpeedValue",
    0x9202: "ApertureValue", 0x9203: "BrightnessValue",
    0x9204: "ExposureBiasValue", 0x9205: "MaxApertureValue",
    0x9206: "SubjectDistance", 0x9207: "MeteringMode", 0x9208: "LightSource",
    0x9209: "Flash", 0x920A: "FocalLength", 0x9214: "SubjectArea",
    0x927C: "MakerNote", 0x9286: "UserComment", 0x9290: "SubSecTime",
    0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized",
    0x9400: "Temperature", 0x9401: "Humidity", 0x9402: "Pressure",
    0x9403: "WaterDepth", 0x9404: "Acceleration", 0x9405: "CameraElevationAngle",
    0xA000: "FlashpixVersion", 0xA001: "ColorSpace",
    0xA002: "PixelXDimension", 0xA003: "PixelYDimension",
    0xA004: "RelatedSoundFile", 0xA005: "InteropIFDPointer",
    0xA20B: "FlashEnergy", 0xA20E: "FocalPlaneXResolution",
    0xA20F: "FocalPlaneYResolution", 0xA210: "FocalPlaneResolutionUnit",
    0xA214: "SubjectLocation", 0xA215: "ExposureIndex", 0xA217: "SensingMethod",
    0xA300: "FileSource", 0xA301: "SceneType", 0xA302: "CVAPattern",
    0xA401: "CustomRendered", 0xA402: "ExposureMode", 0xA403: "WhiteBalance",
    0xA404: "DigitalZoomRatio", 0xA405: "FocalLengthIn35mmFilm",
    0xA406: "SceneCaptureType", 0xA407: "GainControl", 0xA408: "Contrast",
    0xA409: "Saturation", 0xA40A: "Sharpness",
    0xA40B: "DeviceSettingDescription", 0xA40C: "SubjectDistanceRange",
    0xA420: "ImageUniqueID", 0xA430: "CameraOwnerName",
    0xA431: "BodySerialNumber", 0xA432: "LensSpecification",
    0xA433: "LensMake", 0xA434: "LensModel", 0xA435: "LensSerialNumber",
    0xA460: "CompositeImage", 0xA500: "Gamma",
}

XP_UTF16_TAGS = {0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F}

GPS_TAGS = {
    0x00: "GPSVersionID", 0x01: "GPSLatitudeRef", 0x02: "GPSLatitude",
    0x03: "GPSLongitudeRef", 0x04: "GPSLongitude", 0x05: "GPSAltitudeRef",
    0x06: "GPSAltitude", 0x07: "GPSTimeStamp", 0x08: "GPSSatellites",
    0x09: "GPSStatus", 0x0A: "GPSMeasureMode", 0x0B: "GPSDOP",
    0x0C: "GPSSpeedRef", 0x0D: "GPSSpeed", 0x0E: "GPSTrackRef",
    0x0F: "GPSTrack", 0x10: "GPSImgDirectionRef", 0x11: "GPSImgDirection",
    0x12: "GPSMapDatum", 0x13: "GPSDestLatitudeRef", 0x14: "GPSDestLatitude",
    0x15: "GPSDestLongitudeRef", 0x16: "GPSDestLongitude",
    0x17: "GPSDestBearingRef", 0x18: "GPSDestBearing",
    0x19: "GPSDestDistanceRef", 0x1A: "GPSDestDistance",
    0x1B: "GPSProcessingMethod", 0x1C: "GPSAreaInformation",
    0x1D: "GPSDateStamp", 0x1E: "GPSDifferential",
    0x1F: "GPSHPositioningError",
}

MP4_BOXES = {
    "ftyp": "File type / brand", "styp": "Segment type", "moov": "Movie",
    "mvhd": "Movie header", "trak": "Track", "tkhd": "Track header",
    "mdia": "Media", "mdhd": "Media header", "hdlr": "Handler",
    "minf": "Media information", "vmhd": "Video media header",
    "smhd": "Sound media header", "hmhd": "Hint media header",
    "nmhd": "Null media header", "stbl": "Sample table",
    "stsd": "Sample description", "stts": "Decoding time to sample",
    "ctts": "Composition time to sample", "stss": "Sync samples",
    "stsc": "Sample to chunk", "stsz": "Sample sizes", "stz2": "Compact sizes",
    "stco": "Chunk offsets", "co64": "Chunk offsets (64)", "udta": "User data",
    "meta": "Metadata", "ilst": "Item list", "data": "Data atom",
    "free": "Free space", "skip": "Free space", "wide": "Wide placeholder",
    "mdat": "Media data", "moof": "Movie fragment", "mfhd": "Fragment header",
    "traf": "Track fragment", "tfhd": "Track fragment header",
    "trun": "Track fragment run", "mvex": "Movie extends",
    "trex": "Track extends", "mehd": "Fragment duration",
    "mfra": "Fragment random access", "sidx": "Segment index",
    "edts": "Edit list", "elst": "Edit list entry", "dinf": "Data information",
    "dref": "Data reference", "keys": "Metadata keys", "mdta": "Metadata tags",
    "uuid": "UUID box", "pdin": "Progressive download",
    "sbgp": "Sample group", "sgpd": "Sample group description",
    "wave": "Wave", "esds": "ES descriptor",
    "avcC": "AVC config", "hvcC": "HEVC config", "av1C": "AV1 config",
    "vpcC": "VP codec config", "colr": "Colour information",
    "pasp": "Pixel aspect ratio", "clap": "Clean aperture",
    "btrt": "Bitrate", "gama": "Gamma", "fiel": "Field info",
    "chan": "Channel layout", "mp4a": "AAC audio", "avc1": "H.264 video",
    "hvc1": "HEVC video", "hev1": "HEVC video", "vp09": "VP9 video",
    "av01": "AV1 video", "mp4v": "MPEG-4 video", "ac-3": "AC-3 audio",
    "ec-3": "E-AC-3 audio", "Opus": "Opus audio", "fLaC": "FLAC audio",
    "alac": "ALAC audio", "tmcd": "Timecode", "cslg": "Composition shift",
    "sdtp": "Sample dependency", "gnre": "Genre",
}

MP4_CONTAINERS = {
    "moov", "trak", "mdia", "minf", "stbl", "udta", "ilst", "edts",
    "dinf", "mvex", "moof", "traf", "mfra", "stsd", "wave", "gmhd",
}

VISUAL_ENTRIES = {"avc1", "avc3", "hvc1", "hev1", "av01", "vp09", "vp08",
                 "mp4v", "encv", "dvh1", "dvhe", "s263", "jpeg"}
AUDIO_ENTRIES = {"mp4a", "ac-3", "ec-3", "Opus", "alac", "fLaC", "enca",
                 "samr", "sawb", "twos", "sowt", "lpcm"}
SAMPLE_ENTRY_SKIP = {**{k: 78 for k in VISUAL_ENTRIES},
                     **{k: 28 for k in AUDIO_ENTRIES}}

MP4_ITEMS = {
    "\xa9nam": "Title", "\xa9ART": "Artist", "\xa9alb": "Album",
    "\xa9day": "Year/Date", "\xa9cmt": "Comment", "\xa9gen": "Genre",
    "\xa9wrt": "Composer", "\xa9too": "Encoding tool",
    "\xa9des": "Description", "\xa9enc": "Encoded by",
    "\xa9cpy": "Copyright", "\xa9prd": "Producer", "\xa9swr": "Software",
    "\xa9mak": "Make", "\xa9mod": "Model", "\xa9xyz": "GPS coordinates",
    "\xa9grp": "Grouping", "\xa9lyr": "Lyrics",
    "aART": "Album artist", "trkn": "Track number", "disk": "Disc number",
    "covr": "Cover art", "gnre": "Genre (ID)", "tmpo": "Tempo",
    "cpil": "Compilation", "pgap": "Gapless", "stik": "Media type",
    "rtng": "Rating", "purl": "Podcast URL", "egid": "Episode GUID",
    "catg": "Category", "keyw": "Keywords", "purd": "Purchase date",
    "sonm": "Sort name", "soar": "Sort artist", "soal": "Sort album",
    "soco": "Sort composer", "sosn": "Sort show", "tvsh": "TV show",
    "tven": "TV episode ID", "tvnn": "TV network", "tvsn": "TV season",
    "tves": "TV episode", "desc": "Description", "ldes": "Long description",
    "hdvd": "HD video", "pcst": "Podcast", "----": "Freeform",
}

MP4_DATA_TYPES = {
    0: "binary", 1: "UTF-8", 2: "UTF-16", 3: "S/JIS", 4: "UTF-8 sort",
    5: "UTF-16 sort", 13: "JPEG", 14: "PNG", 21: "BE signed int",
    22: "BE unsigned int", 23: "BE float32", 24: "BE float64",
    27: "BMP", 28: "QuickTime metadata",
}

EBML_NAMES = {
    0x1A45DFA3: "EBML", 0x4286: "EBMLVersion", 0x42F7: "EBMLReadVersion",
    0x42F2: "EBMLMaxIDLength", 0x42F3: "EBMLMaxSizeLength",
    0x4282: "DocType", 0x4287: "DocTypeVersion", 0x4285: "DocTypeReadVersion",
    0x18538067: "Segment", 0x114D9B74: "SeekHead", 0x4DBB: "Seek",
    0x53AB: "SeekID", 0x53AC: "SeekPosition", 0x1549A966: "Info",
    0x2AD7B1: "TimestampScale", 0x4489: "Duration", 0x4D80: "MuxingApp",
    0x5741: "WritingApp", 0x4461: "DateUTC", 0x7BA9: "Title",
    0x73A4: "SegmentUID", 0x3EED: "PrevUID", 0x3EB923: "NextUID",
    0x7384: "SegmentFilename", 0x1654AE6B: "Tracks", 0xAE: "TrackEntry",
    0xD7: "TrackNumber", 0x73C5: "TrackUID", 0x83: "TrackType",
    0xB9: "FlagEnabled", 0x88: "FlagDefault", 0x55AA: "FlagForced",
    0x9C: "FlagLacing", 0x23E383: "DefaultDuration", 0x536E: "Name",
    0x22B59C: "Language", 0x86: "CodecID", 0x63A2: "CodecPrivate",
    0x258688: "CodecName", 0x56AA: "CodecDelay", 0x56BB: "SeekPreRoll",
    0xE0: "Video", 0xB0: "PixelWidth", 0xBA: "PixelHeight",
    0x54B0: "DisplayWidth", 0x54BA: "DisplayHeight", 0x54B2: "DisplayUnit",
    0x9A: "FlagInterlaced", 0x53B8: "StereoMode", 0x2EB524: "ColourSpace",
    0xE1: "Audio", 0xB5: "SamplingFrequency", 0x9F: "Channels",
    0x6264: "BitDepth", 0x78B5: "OutputSamplingFrequency",
    0x1F43B675: "Cluster", 0xE7: "Timestamp", 0xA7: "Position",
    0xAB: "PrevSize", 0xA3: "SimpleBlock", 0xA0: "BlockGroup",
    0xA1: "Block", 0x9B: "BlockDuration", 0x1254C367: "Tags",
    0x7373: "Tag", 0x63C0: "Targets", 0x68CA: "TargetTypeValue",
    0x63C5: "TagTrackUID", 0x63C6: "TagEditionUID", 0x63C9: "TagChapterUID",
    0x63CA: "TagAttachmentUID", 0x67C8: "SimpleTag", 0x45A3: "TagName",
    0x4487: "TagString", 0x4484: "TagBinary", 0x4485: "TagLanguage",
    0x447A: "TagDefault", 0x1941A469: "Attachments", 0x61A7: "AttachedFile",
    0x467E: "FileDescription", 0x466E: "FileName", 0x4660: "FileMimeType",
    0x465C: "FileData", 0x46AE: "FileUID", 0x1043A770: "Chapters",
    0x45B9: "EditionEntry", 0x45BC: "EditionUID", 0xB6: "ChapterAtom",
    0x73C4: "ChapterUID", 0x91: "ChapterTimeStart", 0x92: "ChapterTimeEnd",
    0x80: "ChapterDisplay", 0x85: "ChapString", 0x437C: "ChapLanguage",
    0x1C53BB6B: "Cues", 0xBB: "CuePoint", 0xB3: "CueTime",
    0xB7: "CueTrackPositions", 0xF7: "CueTrack", 0xF1: "CueClusterPosition",
    0xEC: "Void", 0xBF: "CRC-32", 0x55B0: "Colour",
    0x55B1: "MatrixCoefficients", 0x55B2: "BitsPerChannel",
    0x55B9: "Range", 0x55BA: "TransferCharacteristics", 0x55BB: "Primaries",
    0x55D0: "MasteringMetadata", 0x55D1: "PrimaryRChromaticityX",
    0x55D2: "PrimaryRChromaticityY", 0x55D3: "PrimaryGChromaticityX",
    0x55D4: "PrimaryGChromaticityY", 0x55D5: "PrimaryBChromaticityX",
    0x55D6: "PrimaryBChromaticityY", 0x55D7: "WhitePointChromaticityX",
    0x55D8: "WhitePointChromaticityY", 0x55D9: "LuminanceMax",
    0x55DA: "LuminanceMin", 0x7670: "Projection",
}

EBML_MASTERS = {
    0x1A45DFA3, 0x18538067, 0x114D9B74, 0x4DBB, 0x1549A966, 0x1654AE6B,
    0xAE, 0xE0, 0xE1, 0x1F43B675, 0xA0, 0x1254C367, 0x7373, 0x63C0,
    0x67C8, 0x1941A469, 0x61A7, 0x1043A770, 0x45B9, 0xB6, 0x80,
    0x1C53BB6B, 0xBB, 0xB7, 0x55B0, 0x55D0, 0x7670,
}

# Top-level Segment children used to recover boundaries when a Cluster has unknown size (-1)
EBML_SEGMENT_CHILDREN = {
    0x114D9B74,  # SeekHead
    0x1549A966,  # Info
    0x1654AE6B,  # Tracks
    0x1F43B675,  # Cluster
    0x1254C367,  # Tags
    0x1941A469,  # Attachments
    0x1043A770,  # Chapters
    0x1C53BB6B,  # Cues
    0x1A45DFA3,  # Concatenated EBML header
}

EBML_STRINGS = {
    0x4282, 0x4D80, 0x5741, 0x7BA9, 0x536E, 0x22B59C, 0x86, 0x258688,
    0x45A3, 0x4487, 0x4485, 0x466E, 0x4660, 0x467E, 0x7384, 0x85, 0x437C,
}

EBML_FLOATS = {0x4489, 0xB5, 0x78B5, 0x55D9, 0x55DA}

XMP_UUID = "be7acfcb97a942e89c71999491e3afac"   # Adobe XMP inside MP4/MOV

EBML_BINARY = {0x73A4, 0x3EED, 0x3EB923, 0x63A2, 0x4484, 0x465C, 0x2EB524, 0x53AB}


# --------------------------------------------------------------------------- #
# generic file facts
# --------------------------------------------------------------------------- #

def sniff_container(head):
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return "matroska"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if head[:2] == b"\xff\xd8":
        return "jpeg"
    if head[4:8] in (b"ftyp", b"styp", b"moov", b"mdat", b"free",
                     b"skip", b"wide", b"uuid", b"pdin", b"sidx", b"moof"):
        return "isobmff"
    if head[:4] == b"RIFF":
        if head[8:12] == b"WEBP":
            return "webp"
        if head[8:12] == b"AVI ":
            return "avi"
        return "riff"
    if head[:4] == b"II*\x00" or head[:4] == b"MM\x00*":
        return "tiff"
    if head[:5] == b"%PDF-":
        return "pdf"
    if head[:4] == b"GIF8":
        return "gif"
    return "unknown"


def hash_file(path, algos=("sha256", "sha1", "md5")):
    hs = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for h in hs.values():
                h.update(chunk)
    return {a: h.hexdigest() for a, h in hs.items()}


def file_facts(a: Analysis):
    st = a.path.stat()
    a.size = st.st_size
    a.add("file", "Name", a.path.name)
    a.add("file", "Path", str(a.path.resolve()))
    a.add("file", "Size", f"{st.st_size:,} bytes ({human_size(st.st_size)})")
    for label, ts in (("Modified (mtime)", st.st_mtime),
                      ("Accessed (atime)", st.st_atime),
                      ("Changed (ctime/inode)", st.st_ctime)):
        d = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
        a.add("file", label, f"{fmt_utc(d)}  |  {fmt_ist(d)}")
    if os.name != "nt":
        a.add("file", "Inode", st.st_ino)
        a.add("file", "Mode", oct(st.st_mode))
    a.add("file", "Detected container", a.container)


# --------------------------------------------------------------------------- #
# ISO-BMFF (MP4 / MOV / M4A / 3GP / HEIC)
# --------------------------------------------------------------------------- #

def _box_type(raw):
    return raw.decode("latin-1", "replace")


def _tkhd_rotation(mat_bytes):
    """Extract rotation angle (0/90/180/270) from 36-byte QuickTime matrix."""
    if len(mat_bytes) < 36:
        return None
    vals = struct.unpack(">9i", mat_bytes[:36])
    a = vals[0] / 65536.0
    b = vals[1] / 65536.0
    if a == 0.0 and b == 0.0:
        return None
    deg = round(math.degrees(math.atan2(b, a))) % 360
    if deg > 180:            # 270 -> -90, matching ffprobe's convention
        deg -= 360
    return deg


def _looks_like_box_header(data, off, end):
    if off + 8 > end:
        return False
    sz = int.from_bytes(data[off:off + 4], "big")
    typ = data[off + 4:off + 8]
    if sz == 1:
        if off + 16 > end:
            return False
        sz = int.from_bytes(data[off + 8:off + 16], "big")
        if sz < 16 or off + sz > end:
            return False
    elif sz == 0:
        pass
    elif sz < 8 or off + sz > end:
        return False
    return all(32 <= b <= 126 or b >= 0x80 for b in typ)


def mp4_walk(a: Analysis, start, end, depth, parent=""):
    pos = start
    data = a.data
    while pos + 8 <= end:
        if len(a.tree) >= MAX_TREE_NODES:
            a.warn(f"box tree truncated at {MAX_TREE_NODES} nodes")
            a.truncated = True
            return
        size = int.from_bytes(data[pos:pos + 4], "big")
        typ = _box_type(data[pos + 4:pos + 8])
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                a.warn(f"truncated 64-bit box header at 0x{pos:x}")
                a.truncated = True
                return
            size = int.from_bytes(data[pos + 8:pos + 16], "big")
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            a.warn(f"malformed box '{typ}' at 0x{pos:x} (size {size} exceeds parent)")
            a.truncated = True
            return

        body = pos + hdr
        body_end = pos + size
        blen = body_end - body
        detail = ""
        child_start = None

        if typ in ("ftyp", "styp"):
            if blen >= 8:
                major = _box_type(data[body:body + 4])
                minor = int.from_bytes(data[body + 4:body + 8], "big")
                brands = []
                p = body + 8
                while p + 4 <= body_end:
                    brands.append(_box_type(data[p:p + 4]))
                    p += 4
                detail = f"major={major} minor={minor} compatible={','.join(brands)}"
                a.add("container", f"{typ}.major_brand", major, pos)
                a.add("container", f"{typ}.minor_version", minor, pos)
                for b in brands:
                    a.add("container", f"{typ}.compatible_brand", b, pos)
            else:
                a.warn(f"truncated '{typ}' box ({blen}B) at 0x{pos:x}")

        elif typ in ("mvhd", "mdhd"):
            if blen >= 4:
                v = data[body]
                need = 32 if v == 1 else 20
                if blen < need:
                    a.warn(f"truncated '{typ}' v{v} box ({blen}B) at 0x{pos:x}")
                else:
                    if v == 1:
                        ct = int.from_bytes(data[body + 4:body + 12], "big")
                        mt = int.from_bytes(data[body + 12:body + 20], "big")
                        ts = int.from_bytes(data[body + 20:body + 24], "big")
                        du = int.from_bytes(data[body + 24:body + 32], "big")
                    else:
                        ct = int.from_bytes(data[body + 4:body + 8], "big")
                        mt = int.from_bytes(data[body + 8:body + 12], "big")
                        ts = int.from_bytes(data[body + 12:body + 16], "big")
                        du = int.from_bytes(data[body + 16:body + 20], "big")
                    cdt, mdt = from_mac(ct), from_mac(mt)
                    secs = du / ts if ts else 0
                    detail = (f"created={fmt_utc(cdt)} modified={fmt_utc(mdt)} "
                              f"timescale={ts} duration={du} ({secs:.3f}s)")
                    a.add("container", f"{typ}.creation_time", fmt_utc(cdt), pos, f"raw={ct}")
                    a.add("container", f"{typ}.modification_time", fmt_utc(mdt), pos, f"raw={mt}")
                    a.add("container", f"{typ}.timescale", ts, pos)
                    a.add("container", f"{typ}.duration", f"{du} ({secs:.3f}s)", pos)
                    lang_off = body + (32 if v == 1 else 20)
                    if typ == "mdhd" and lang_off + 2 <= body_end:
                        lang = int.from_bytes(data[lang_off:lang_off + 2], "big")
                        if lang:
                            l = "".join(chr(0x60 + ((lang >> s) & 0x1F)) for s in (10, 5, 0))
                            a.add("container", "mdhd.language", l, pos)

        elif typ == "tkhd":
            if blen >= 4:
                v = data[body]
                need = 96 if v == 1 else 84
                if blen < need:
                    a.warn(f"truncated 'tkhd' v{v} box ({blen}B) at 0x{pos:x}")
                else:
                    if v == 1:
                        ct = int.from_bytes(data[body + 4:body + 12], "big")
                        mt = int.from_bytes(data[body + 12:body + 20], "big")
                        tid = int.from_bytes(data[body + 20:body + 24], "big")
                        du = int.from_bytes(data[body + 28:body + 36], "big")
                        mat_off = body + 52
                        wh = body + 88
                    else:
                        ct = int.from_bytes(data[body + 4:body + 8], "big")
                        mt = int.from_bytes(data[body + 8:body + 12], "big")
                        tid = int.from_bytes(data[body + 12:body + 16], "big")
                        du = int.from_bytes(data[body + 20:body + 24], "big")
                        mat_off = body + 40
                        wh = body + 76
                    cdt, mdt = from_mac(ct), from_mac(mt)
                    w = int.from_bytes(data[wh:wh + 4], "big") / 65536.0
                    h = int.from_bytes(data[wh + 4:wh + 8], "big") / 65536.0
                    rot = _tkhd_rotation(bytes(data[mat_off:mat_off + 36]))
                    detail = f"track_id={tid} created={fmt_utc(cdt)} {w:.0f}x{h:.0f}"
                    if rot:
                        detail += f" rot={rot}°"
                    a.add("container", "tkhd.track_id", tid, pos)
                    a.add("container", "tkhd.creation_time", fmt_utc(cdt), pos, f"raw={ct}")
                    a.add("container", "tkhd.modification_time", fmt_utc(mdt), pos, f"raw={mt}")
                    a.add("container", "tkhd.duration", du, pos)
                    if w or h:
                        a.add("container", "tkhd.display_size", f"{w:.0f}x{h:.0f}", pos)
                    if rot:
                        a.add("container", "tkhd.rotation", rot, pos)

        elif typ == "hdlr":
            if blen >= 12:
                handler = _box_type(data[body + 8:body + 12])
                name = ""
                if blen > 24:
                    name = data[body + 24:body_end].split(b"\x00")[0].decode("utf-8", "replace")
                detail = f"handler={handler} name={name!r}"
                a.add("container", "hdlr.handler_type", handler, pos)
                if name:
                    a.add("container", "hdlr.name", name, pos)
            else:
                a.warn(f"truncated 'hdlr' box ({blen}B) at 0x{pos:x}")

        elif typ == "elst":
            if blen >= 8:
                n = int.from_bytes(data[body + 4:body + 8], "big")
                detail = f"{n} edit entr{'y' if n == 1 else 'ies'}"
                a.add("container", "elst.entries", n, pos)

        elif typ == "stsd":
            if blen >= 8:
                n = int.from_bytes(data[body + 4:body + 8], "big")
                detail = f"{n} sample description(s)"
                child_start = body + 8

        elif typ == "meta":
            # ISO 'meta' is a FullBox (4-byte version+flags), QuickTime's is not
            if blen >= 12 and data[body] == 0 and _looks_like_box_header(data, body + 4, body_end):
                child_start = body + 4
                detail = "fullbox"
            elif blen >= 8 and _looks_like_box_header(data, body, body_end):
                child_start = body
                detail = "quicktime-style"
            elif blen >= 4 and data[body:body + 4] == b"\x00\x00\x00\x00":
                child_start = body + 4
                detail = "fullbox"
            else:
                child_start = body
                detail = "quicktime-style"

        elif typ == "keys":
            if blen >= 8:
                n = int.from_bytes(data[body + 4:body + 8], "big")
                detail = f"{n} key(s)"
                p = body + 8
                for i in range(min(n, 256)):
                    if p + 8 > body_end:
                        break
                    ksize = int.from_bytes(data[p:p + 4], "big")
                    if ksize < 8 or p + ksize > body_end:
                        break
                    ns = _box_type(data[p + 4:p + 8])
                    kname = bytes(data[p + 8:p + ksize]).decode("utf-8", "replace")
                    a.mdta_keys.append(kname)
                    a.add("container", f"keys[{i + 1}]", f"{ns}:{kname}", p)
                    a.tree.append(Node(depth + 1, p, ksize, "key", kname))
                    p += ksize
            child_start = None

        elif typ == "ilst":
            child_start = body
            detail = "item list"

        elif typ in MP4_CONTAINERS:
            child_start = body

        elif typ == "mdat":
            detail = f"{human_size(size)} of media payload"
            a.add("container", "mdat.offset", f"0x{body:x}", pos)
            a.add("container", "mdat.size", f"{size - hdr:,} bytes", pos)

        elif typ == "uuid":
            if blen >= 16:
                uid = bytes(data[body:body + 16]).hex()
                detail = f"uuid={uid}"
                a.add("container", "uuid", uid, pos)
                if uid == XMP_UUID:
                    xml = bytes(data[body + 16:body_end]).decode("utf-8", "replace")
                    a.add("container", "uuid.xmp", f"{len(xml)} chars of XMP", pos)
                    _extract_xmp(a, xml, pos)
                elif body + 16 < body_end and _looks_like_box_header(data, body + 16, body_end):
                    child_start = body + 16
            else:
                a.warn(f"truncated 'uuid' box ({blen}B) at 0x{pos:x}")

        elif typ in ("stts", "ctts", "stsc", "stco", "co64", "stss", "sdtp", "sbgp"):
            if blen >= 8:
                n = int.from_bytes(data[body + 4:body + 8], "big")
                detail = f"{n} entries"
                a.add("container", f"{typ}.entry_count", n, pos)

        elif typ == "stsz":
            if blen >= 12:
                sample_size = int.from_bytes(data[body + 4:body + 8], "big")
                n = int.from_bytes(data[body + 8:body + 12], "big")
                detail = f"{n} samples" + (f", {sample_size}B fixed" if sample_size else ", variable")
                a.add("container", "stsz.sample_count", n, pos)
                if sample_size:
                    a.add("container", "stsz.fixed_sample_size", sample_size, pos)

        a.tree.append(Node(depth, pos, size, typ, detail))

        if parent == "ilst":
            # children of ilst are metadata items: \xa9nam, trkn, ----, ...
            mp4_item(a, body, body_end, pos, typ, depth + 1)
        elif parent == "udta" and typ in MP4_ITEMS:
            # QuickTime/iOS write udta/©nam directly, with no ilst wrapper
            mp4_quicktime_item(a, body, body_end, pos, typ)
        elif typ == "ilst":
            mp4_walk(a, body, body_end, depth + 1, parent="ilst")
        elif typ in SAMPLE_ENTRY_SKIP:
            mp4_sample_entry(a, body, body_end, typ, depth + 1)
        elif child_start is not None:
            mp4_walk(a, child_start, body_end, depth + 1, parent=typ)
        pos = body_end

    if pos != end:
        a.warn(f"trailing {end - pos} unparsed byte(s) in '{parent or 'root'}' at 0x{pos:x}")


def mp4_quicktime_item(a: Analysis, body, body_end, pos, typ):
    """QuickTime user-data item: [textlen:2][language:2][text], no data box."""
    raw = bytes(a.data[body:body_end])
    label = MP4_ITEMS.get(typ, typ)
    if len(raw) >= 8 and raw[4:8] == b"data":      # iTunes-style nested data box
        mp4_item(a, body, body_end, pos, typ, 0)
        return
    if len(raw) >= 4:
        tlen = int.from_bytes(raw[0:2], "big")
        lang = int.from_bytes(raw[2:4], "big")
        text = raw[4:4 + tlen] if tlen else raw[4:]
        try:
            shown = text.decode("utf-8")
        except UnicodeDecodeError:
            shown = text.decode("latin-1", "replace")
        a.add("container", f"udta.{label}", shown, pos, f"language={lang}")
    else:
        a.add("container", f"udta.{label}", printable(raw), pos)


def mp4_item_label(a: Analysis, typ):
    """ilst item name: standard four-char code, or an mdta key by index."""
    if typ in MP4_ITEMS:
        return MP4_ITEMS[typ]
    raw = typ.encode("latin-1", "replace")
    if len(raw) == 4 and not any(32 <= b < 127 for b in raw):
        idx = int.from_bytes(raw, "big")
        if 0 < idx <= len(a.mdta_keys):
            return a.mdta_keys[idx - 1]
        return f"key#{idx}"
    return typ


def mp4_sample_entry(a: Analysis, body, body_end, typ, depth):
    """avc1/mp4a/... : fixed-size header, then codec configuration boxes"""
    skip = SAMPLE_ENTRY_SKIP[typ]
    blen = body_end - body
    if blen < skip:
        a.warn(f"truncated sample entry '{typ}' ({blen}B < {skip}B) at 0x{body:x}")
        return
    if typ in VISUAL_ENTRIES:
        w = int.from_bytes(a.data[body + 24:body + 26], "big")
        h = int.from_bytes(a.data[body + 26:body + 28], "big")
        a.add("container", "sample_entry.dimensions", f"{w}x{h}", body,
              f"codec={typ}")
    elif typ in AUDIO_ENTRIES:
        ch = int.from_bytes(a.data[body + 16:body + 18], "big")
        ss = int.from_bytes(a.data[body + 24:body + 28], "big") >> 16
        a.add("container", "sample_entry.audio", f"{ch} ch, {ss} Hz", body,
              f"codec={typ}")
    a.add("container", "sample_entry.codec", typ, body)
    child = body + skip
    if child < body_end:
        mp4_walk(a, child, body_end, depth, parent=typ)


def mp4_item(a: Analysis, start, end, parent_off, typ, depth):
    """parse the data atom(s) (and mean/name for ----) inside an ilst item"""
    pos = start
    ff_mean = ""
    ff_name = ""
    while pos + 8 <= end:
        size = int.from_bytes(a.data[pos:pos + 4], "big")
        if size < 8 or pos + size > end:
            a.warn(f"malformed ilst sub-atom in '{typ}' at 0x{pos:x}")
            break
        sub = _box_type(a.data[pos + 4:pos + 8])
        body = pos + 8
        sub_end = pos + size
        if sub == "mean" and sub_end >= body + 4:
            ff_mean = bytes(a.data[body + 4:sub_end]).decode("utf-8", "replace")
            a.add("container", "ilst.freeform.mean", ff_mean, pos)
        elif sub == "name" and sub_end >= body + 4:
            ff_name = bytes(a.data[body + 4:sub_end]).decode("utf-8", "replace")
            a.add("container", "ilst.freeform.name", ff_name, pos)
        elif sub == "data" and sub_end >= body + 8:
            code = int.from_bytes(a.data[body:body + 4], "big") & 0xFFFFFF
            payload = a.data[body + 8:sub_end]
            if typ == "----" and (ff_mean or ff_name):
                label = f"freeform[{ff_mean}:{ff_name}]" if ff_mean else f"freeform[{ff_name}]"
            else:
                label = mp4_item_label(a, typ)
            a.add("container", f"ilst.{label}.type",
                  MP4_DATA_TYPES.get(code, f"type {code}"), pos)
            if typ == "covr":
                a.add("container", "ilst.cover_art",
                      f"{len(payload):,} bytes of "
                      f"{MP4_DATA_TYPES.get(code, 'image')}", pos)
            elif code == 1:
                a.add("container", f"ilst.{label}",
                      bytes(payload).decode("utf-8", "replace"), pos)
            elif code == 2:
                a.add("container", f"ilst.{label}",
                      bytes(payload).decode("utf-16-be", "replace"), pos)
            elif code in (21, 22):
                a.add("container", f"ilst.{label}",
                      int.from_bytes(payload, "big", signed=(code == 21)), pos)
            elif code == 23 and len(payload) >= 4:
                a.add("container", f"ilst.{label}",
                      f"{struct.unpack('>f', bytes(payload[:4]))[0]:g}", pos)
            elif code == 24 and len(payload) >= 8:
                a.add("container", f"ilst.{label}",
                      f"{struct.unpack('>d', bytes(payload[:8]))[0]:g}", pos)
            elif code == 0 and typ == "trkn" and len(payload) >= 4:
                a.add("container", "ilst.track_number",
                      f"{int.from_bytes(payload[2:4], 'big')}/"
                      f"{int.from_bytes(payload[4:6], 'big') if len(payload) >= 6 else 0}", pos)
            else:
                a.add("container", f"ilst.{label}", printable(payload), pos)
        a.tree.append(Node(depth, pos, size, sub, ""))
        pos = sub_end


def mp4_freeform(a, start, end, parent_off, depth):
    mp4_item(a, start, end, parent_off, "----", depth)


def parse_mp4(a: Analysis):
    mp4_walk(a, 0, a.size, 0)
    brands = [t.value for t in a.tags if t.name.endswith("compatible_brand")]
    major = a.get("ftyp.major_brand")
    if major:
        a.add("container", "format.brand_family", major, None,
              "quicktime" if major.startswith("qt") else "iso")
    if any(b in ("qt  ",) for b in brands) or major == "qt  ":
        a.container = "mov (quicktime)"
    elif major in ("isom", "iso2", "iso5", "iso6", "mp41", "mp42", "avc1", "M4V ", "M4A ", "dash"):
        a.container = "mp4"
    elif major and (major == "3gp4" or major.startswith("3gp")):
        a.container = "3gp"
    elif major in ("heic", "heix", "mif1", "msf1", "avif"):
        a.container = major.strip()
    # fragmented?
    if any(t.name == "moof" for t in a.tags) or "moof" in [n.label for n in a.tree]:
        a.add("container", "structure.fragmented", "yes (moof/mvex present)")


# --------------------------------------------------------------------------- #
# EBML (MKV / WebM)
# --------------------------------------------------------------------------- #

def ebml_vint(data, pos, keep_marker):
    if pos >= len(data):
        raise ValueError("eof")
    b = data[pos]
    mask = 0x80
    length = 1
    while length <= 8 and not (b & mask):
        mask >>= 1
        length += 1
    if length > 8:
        raise ValueError("bad vint")
    if pos + length > len(data):
        raise ValueError("truncated vint")
    if keep_marker:
        val = b
        for i in range(1, length):
            val = (val << 8) | data[pos + i]
    else:
        val = b & (mask - 1)
        for i in range(1, length):
            val = (val << 8) | data[pos + i]
        if val == (1 << (7 * length)) - 1:
            val = -1   # unknown size
    return val, length


def _find_next_segment_child(data, start, end):
    """Scan forward for the next valid top-level Segment child when a Cluster has size -1."""
    p = start
    while p + 2 < end:
        if data[p] in (0x1A, 0x11, 0x15, 0x16, 0x1F, 0x12, 0x19, 0x10, 0x1C):
            try:
                eid, idlen = ebml_vint(data, p, True)
                if eid in EBML_SEGMENT_CHILDREN:
                    sz, szlen = ebml_vint(data, p + idlen, False)
                    if sz == -1 or (sz >= 0 and p + idlen + szlen + sz <= end):
                        return p
            except (ValueError, IndexError):
                pass
        p += 1
    return end


def ebml_walk(a: Analysis, start, end, depth, parent_id=None, _state=None):
    data = a.data
    pos = start
    if _state is None:
        _state = {"clusters": 0, "blocks": 0, "first_cluster_off": None}
    while pos < end:
        if len(a.tree) >= MAX_TREE_NODES:
            a.warn(f"element tree truncated at {MAX_TREE_NODES} nodes")
            a.truncated = True
            return
        try:
            eid, idlen = ebml_vint(data, pos, True)
            size, sizelen = ebml_vint(data, pos + idlen, False)
        except (ValueError, IndexError):
            a.warn(f"EBML parse stopped at 0x{pos:x}")
            a.truncated = True
            return
        body = pos + idlen + sizelen
        unknown_size = (size == -1)
        if unknown_size:
            if eid == 0x1F43B675:  # Live/streaming Cluster with unknown size
                body_end = _find_next_segment_child(data, body, end)
            else:
                body_end = end
            size = body_end - body
        else:
            body_end = body + size
            if body_end > end:
                a.warn(f"EBML element 0x{eid:X} at 0x{pos:x} overruns parent")
                a.truncated = True
                body_end = end
                size = body_end - body
        name = EBML_NAMES.get(eid, f"Unknown_0x{eid:X}")
        detail = ""

        if eid in EBML_MASTERS and size > 0:
            detail = "master (unknown-size)" if unknown_size else "master"
            if eid == 0x1F43B675:  # Cluster: summarise without flooding tags
                _state["clusters"] += 1
                if _state["clusters"] <= MAX_CLUSTER_NODES:
                    a.tree.append(Node(depth, pos, size + idlen + sizelen, name, detail))
                if _state["first_cluster_off"] is None:
                    _state["first_cluster_off"] = pos
                n = 0
                p = body
                while p < body_end and n < 100000:
                    try:
                        cid, cl = ebml_vint(data, p, True)
                        csz, sl = ebml_vint(data, p + cl, False)
                    except (ValueError, IndexError):
                        break
                    if csz < 0 or p + cl + sl + csz > body_end:
                        break
                    if cid in (0xA3, 0xA0):
                        n += 1
                    p += cl + sl + csz
                _state["blocks"] += n
                pos = body_end
                continue
            if eid == 0x1C53BB6B:  # Cues: count cue points, do not add a node per point
                n = 0
                p = body
                while p < body_end:
                    try:
                        cid, cl = ebml_vint(data, p, True)
                        csz, sl = ebml_vint(data, p + cl, False)
                    except (ValueError, IndexError):
                        break
                    if csz < 0 or p + cl + sl + csz > body_end:
                        break
                    if cid == 0xBB:        # CuePoint
                        n += 1
                    p += cl + sl + csz
                a.tree.append(Node(depth, pos, size + idlen + sizelen, name,
                                   f"{detail}, {n} cue point(s)"))
                a.add("container", "cue.count", n, pos)
                pos = body_end
                continue
            a.tree.append(Node(depth, pos, size + idlen + sizelen, name, detail))
            ebml_walk(a, body, body_end, depth + 1, eid, _state)
            pos = body_end
            continue

        val = None
        if eid in EBML_BINARY or (eid not in EBML_NAMES and size > 8):
            # Never pass >8-byte unknown binary elements into int.from_bytes (Python 4300-digit str limit)
            head_raw = bytes(data[body:min(body_end, body + 64)])
            val = head_raw.hex() if size <= 32 else printable(head_raw) + (
                f" ... ({size} bytes total)" if size > 64 else "")
        elif eid in EBML_STRINGS:
            raw = bytes(data[body:min(body_end, body + 65536)])
            val = raw.decode("utf-8", "replace").strip("\x00")
        elif eid in EBML_FLOATS:
            raw = bytes(data[body:body_end])
            if size == 4:
                val = struct.unpack(">f", raw)[0]
            elif size == 8:
                val = struct.unpack(">d", raw)[0]
            elif size == 0:
                val = 0.0
            else:
                val = raw.hex()
        elif eid == 0x4461:
            raw = bytes(data[body:body_end])
            d = from_ebml_date(int.from_bytes(raw, "big", signed=True))
            val = fmt_utc(d)
        elif size == 0:
            val = ""
        else:
            raw = bytes(data[body:body_end])
            val = int.from_bytes(raw, "big")

        if eid == 0x4489 and isinstance(val, float):
            scale = a.ts_scale or 1_000_000
            a.add("container", "duration", f"{val:.3f} ticks "
                  f"({val * scale / 1e9:.3f}s)", pos)
            detail = f"{val * scale / 1e9:.3f}s"
        elif eid == 0x4461:
            raw_int = int.from_bytes(bytes(data[body:body_end]), "big", signed=True)
            a.add("container", "date_utc", val, pos, f"raw={raw_int}")
            detail = val
        elif eid == 0x2AD7B1:
            a.ts_scale = int(val) if isinstance(val, int) else 1_000_000
            a.add("container", "timestamp_scale", f"{val} ns", pos)
            detail = f"{val} ns"
        elif eid == 0x73C5:
            a.add("container", "track_uid", f"{val} (0x{val:X})", pos)
            detail = f"uid={val}"
        elif eid == 0x83:
            types = {1: "video", 2: "audio", 3: "complex", 16: "logo",
                     17: "subtitle", 18: "buttons", 32: "control"}
            a.add("container", "track_type", types.get(val, val), pos)
            detail = types.get(val, str(val))
        elif eid == 0xBF:
            crc_v = int.from_bytes(bytes(data[body:body_end]), "big")
            a.add("container", "CRC-32", f"0x{crc_v:08x}", pos)
            detail = f"0x{crc_v:08x}"
        elif eid not in EBML_NAMES:
            a.add("container", f"Unknown_0x{eid:X}", val, pos,
                  "element ID not in the name table")
            detail = clip(val, 40)
        else:
            a.add("container", name, val, pos)
            detail = clip(val, 60)

        a.tree.append(Node(depth, pos, size + idlen + sizelen, name, detail))
        pos = body_end

    if depth == 0 and _state["clusters"] > 0:
        a.add("container", "cluster.count", _state["clusters"],
              _state["first_cluster_off"])
        a.add("container", "cluster.block_count", _state["blocks"],
              _state["first_cluster_off"],
              f"across {_state['clusters']} cluster(s)")


def parse_ebml(a: Analysis):
    ebml_walk(a, 0, a.size, 0)
    doctype = a.get("DocType")
    if doctype:
        a.container = doctype.lower()


# --------------------------------------------------------------------------- #
# EXIF / TIFF
# --------------------------------------------------------------------------- #

TIFF_TYPES = {1: ("BYTE", 1), 2: ("ASCII", 1), 3: ("SHORT", 2), 4: ("LONG", 4),
              5: ("RATIONAL", 8), 6: ("SBYTE", 1), 7: ("UNDEFINED", 1),
              8: ("SSHORT", 2), 9: ("SLONG", 4), 10: ("SRATIONAL", 8),
              11: ("FLOAT", 4), 12: ("DOUBLE", 8), 13: ("IFD", 4)}


def _read_values(data, base, limit, endian, typ, count, value_off, inline_off):
    if typ not in TIFF_TYPES or count <= 0:
        return None
    _, width = TIFF_TYPES[typ]
    total = width * count
    if total <= 4:
        if inline_off + total > limit:
            return None
        raw = data[inline_off:inline_off + total]      # value is stored inline
    else:
        start = base + value_off
        if start < base or start + total > limit:
            return None
        raw = data[start:start + total]
    if len(raw) < total:
        return None
    fmt_map = {1: "B", 2: "B", 3: "H", 4: "I", 5: "I", 6: "b", 7: "B",
               8: "h", 9: "i", 10: "i", 11: "f", 12: "d", 13: "I"}
    f = fmt_map[typ]
    n = count * 2 if typ in (5, 10) else count   # RATIONAL/SRATIONAL = 2 x 32-bit
    try:
        vals = list(struct.unpack(endian + f * n, raw))
    except struct.error:
        return None
    if typ in (5, 10):
        out = []
        for i in range(0, len(vals) - 1, 2):
            num, den = vals[i], vals[i + 1]
            out.append(f"{num}/{den}" if den == 0 else f"{num}/{den} ({num / den:g})")
        return out
    return vals


def _fmt_exif_value(tag, typ, vals, raw_bytes):
    if tag in XP_UTF16_TAGS and typ in (1, 7):
        b = bytes(raw_bytes)
        while len(b) >= 2 and b[-2:] == b"\x00\x00":
            b = b[:-2]
        return b.decode("utf-16-le", "replace")
    if typ == 2:
        s = bytes(raw_bytes).split(b"\x00")[0].decode("utf-8", "replace")
        return s
    if typ == 7:
        b = bytes(raw_bytes)
        if len(b) > 64:
            return printable(b)
        try:
            txt = b.decode("ascii")
            if txt.isprintable():
                return f"{txt!r} ({printable(b)})"
        except UnicodeDecodeError:
            pass
        return printable(b)
    if vals is None:
        return None
    if len(vals) == 1:
        return vals[0]
    return ", ".join(str(v) for v in vals[:12]) + (" ..." if len(vals) > 12 else "")


def parse_tiff(a: Analysis, base, length, group_prefix="exif", label="EXIF"):
    data = a.data
    limit = min(len(data), base + length)
    if base + 8 > limit:
        a.warn("TIFF/EXIF header out of range")
        return
    bo = bytes(data[base:base + 2])
    if bo == b"II":
        endian = "<"
    elif bo == b"MM":
        endian = ">"
    else:
        a.warn("bad TIFF byte-order mark")
        return
    magic = struct.unpack(endian + "H", data[base + 2:base + 4])[0]
    if magic != 0x002A:
        a.warn(f"unexpected TIFF magic 0x{magic:04x} (expected 0x002a)")
        return
    ifd0 = struct.unpack(endian + "I", data[base + 4:base + 8])[0]
    a.add(group_prefix, "TIFF.byte_order", "little-endian (II)" if endian == "<"
          else "big-endian (MM)", base)
    a.add(group_prefix, "TIFF.magic", f"0x{magic:04x}", base + 2)

    visited = set()
    queue = [(ifd0, "IFD0")]
    while queue:
        offset, ifd_name = queue.pop(0)
        if offset in visited or offset < 8 or len(visited) > 16:
            continue
        visited.add(offset)
        if base + offset + 2 > limit:
            a.warn(f"{ifd_name} offset 0x{offset:x} outside TIFF segment")
            continue
        try:
            count = struct.unpack(endian + "H", data[base + offset:base + offset + 2])[0]
        except struct.error:
            continue
        if count > 512:
            a.warn(f"{ifd_name} claims {count} entries - implausible, skipped")
            continue
        p = base + offset + 2
        table = GPS_TAGS if "GPS" in ifd_name else EXIF_TAGS
        sub_prefix = "IFD1_" if ifd_name == "IFD1" else ""
        for i in range(count):
            entry = p + i * 12
            if entry + 12 > limit:
                break
            tag, typ, cnt = struct.unpack(endian + "HHI", data[entry:entry + 8])
            value_off = struct.unpack(endian + "I", data[entry + 8:entry + 12])[0]
            name = table.get(tag) or EXIF_TAGS.get(tag) or f"Tag_0x{tag:04x}"
            if typ in TIFF_TYPES and cnt > 0:
                _, width = TIFF_TYPES[typ]
                total = width * cnt
                if total <= 4:
                    raw = data[entry + 8:entry + 8 + total]
                elif base + value_off + total <= limit:
                    raw = data[base + value_off:base + value_off + total]
                else:
                    a.warn(f"{ifd_name}.{name} value overflows TIFF segment, skipped")
                    continue
                vals = _read_values(data, base, limit, endian, typ, cnt, value_off, entry + 8)
                shown = _fmt_exif_value(tag, typ, vals, raw)
            elif cnt == 0:
                continue
            else:
                shown = f"<unknown type {typ}>"
            if shown is None:
                continue
            tname = TIFF_TYPES.get(typ, ("?", 0))[0]
            a.add(group_prefix, f"{ifd_name}.{name}", shown, entry,
                  f"type={tname} count={cnt}" + (f" tag=0x{tag:04x}" if tag not in table else ""))
            if tag in (0x8769, 0xA005):
                sub_name = "ExifIFD" if tag == 0x8769 else "InteropIFD"
                queue.append((value_off, f"{sub_prefix}{sub_name}"))
            elif tag == 0x8825:
                queue.append((value_off, f"{sub_prefix}GPSIFD"))
        # only IFD0 chains to a next IFD (the thumbnail); sub-IFDs have no successor
        nxt_off = p + count * 12
        if ifd_name == "IFD0" and nxt_off + 4 <= limit:
            nxt = struct.unpack(endian + "I", data[nxt_off:nxt_off + 4])[0]
            if nxt >= 8 and base + nxt + 2 <= limit:
                queue.append((nxt, "IFD1"))


def exif_gps_decimal(a: Analysis):
    lat = a.get("GPSIFD.GPSLatitude")
    latref = a.get("GPSIFD.GPSLatitudeRef")
    lon = a.get("GPSIFD.GPSLongitude")
    lonref = a.get("GPSIFD.GPSLongitudeRef")
    if not (lat and lon):
        return None

    def dms(s):
        nums = re.findall(r"(-?\d+)/(\d+)", str(s))
        if len(nums) < 3:
            return None
        vals = [int(n) / int(d) if int(d) else 0.0 for n, d in nums[:3]]
        return vals[0] + vals[1] / 60.0 + vals[2] / 3600.0

    la, lo = dms(lat), dms(lon)
    if la is None or lo is None:
        return None
    if str(latref).strip().upper().startswith("S"):
        la = -la
    if str(lonref).strip().upper().startswith("W"):
        lo = -lo
    if not (-90.0 <= la <= 90.0 and -180.0 <= lo <= 180.0):
        return None
    return la, lo


# --------------------------------------------------------------------------- #
# JPEG
# --------------------------------------------------------------------------- #

JPEG_MARKERS = {
    0xC0: "SOF0 (baseline)", 0xC1: "SOF1 (extended sequential)",
    0xC2: "SOF2 (progressive)", 0xC3: "SOF3 (lossless)", 0xC4: "DHT",
    0xC5: "SOF5", 0xC6: "SOF6", 0xC7: "SOF7", 0xC9: "SOF9",
    0xCA: "SOF10", 0xCB: "SOF11", 0xCC: "DAC", 0xCD: "SOF13",
    0xCE: "SOF14", 0xCF: "SOF15", 0xD8: "SOI", 0xD9: "EOI",
    0xDA: "SOS (scan)", 0xDB: "DQT", 0xDC: "DNL", 0xDD: "DRI",
    0xDE: "DHP", 0xDF: "EXP", 0xFE: "COM (comment)",
}


def _extract_xmp(a: Analysis, xmp: str, pos: int):
    a.add("xmp", "XMP.length", f"{len(xmp)} chars", pos)
    elem_pats = (
        (r"<xmp:CreatorTool>(.*?)</xmp:CreatorTool>", "CreatorTool"),
        (r"<xmp:CreateDate>(.*?)</xmp:CreateDate>", "CreateDate"),
        (r"<xmp:ModifyDate>(.*?)</xmp:ModifyDate>", "ModifyDate"),
        (r"<xmp:MetadataDate>(.*?)</xmp:MetadataDate>", "MetadataDate"),
        (r"<dc:creator>.*?<rdf:li[^>]*>(.*?)</rdf:li>", "dc:creator"),
        (r"<dc:title>.*?<rdf:li[^>]*>(.*?)</rdf:li>", "dc:title"),
        (r"<dc:format>(.*?)</dc:format>", "dc:format"),
        (r"<photoshop:DateCreated>(.*?)</photoshop:DateCreated>", "DateCreated"),
        (r"<exif:GPSLatitude>(.*?)</exif:GPSLatitude>", "GPSLatitude"),
        (r"<exif:GPSLongitude>(.*?)</exif:GPSLongitude>", "GPSLongitude"),
        (r"<xmpMM:DocumentID>(.*?)</xmpMM:DocumentID>", "DocumentID"),
        (r"<xmpMM:InstanceID>(.*?)</xmpMM:InstanceID>", "InstanceID"),
        (r"<tiff:Make>(.*?)</tiff:Make>", "tiff:Make"),
        (r"<tiff:Model>(.*?)</tiff:Model>", "tiff:Model"),
    )
    seen = set()
    for pat, key in elem_pats:
        m = re.search(pat, xmp, re.S)
        if m:
            a.add("xmp", f"XMP.{key}", html.unescape(m.group(1).strip()), pos)
            seen.add(key)
    attr_keys = ("xmp:CreatorTool", "xmp:CreateDate", "xmp:ModifyDate",
                 "xmp:MetadataDate", "dc:format", "photoshop:DateCreated",
                 "exif:GPSLatitude", "exif:GPSLongitude",
                 "xmpMM:DocumentID", "xmpMM:InstanceID", "tiff:Make", "tiff:Model")
    for full_k in attr_keys:
        short_k = full_k.split(":", 1)[1] if not full_k.startswith(("dc:", "tiff:")) else full_k
        if short_k in seen:
            continue
        m = re.search(rf'\b{re.escape(full_k)}=(["\'])(.*?)\1', xmp, re.S)
        if m:
            a.add("xmp", f"XMP.{short_k}", html.unescape(m.group(2).strip()), pos)
    a.add("xmp", "XMP.raw", clip(xmp, 300), pos)


def parse_jpeg(a: Analysis):
    data = a.data
    pos = 2
    n = len(data)
    app_counts = {}
    while pos < n - 1:
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker == 0xFF:
            # ITU-T T.81 allows arbitrary 0xFF fill bytes before any marker
            pos += 1
            continue
        if marker == 0x00 or marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan: entropy data follows
            a.tree.append(Node(0, pos, 2, "SOS", "scan data begins"))
            a.add("container", "jpeg.has_scan_data", "yes", pos)
            break
        if pos + 4 > n:
            a.warn(f"truncated JPEG marker 0x{marker:02X} at 0x{pos:x}")
            a.truncated = True
            break
        seglen = int.from_bytes(data[pos + 2:pos + 4], "big")
        if seglen < 2:
            a.warn(f"zero-length JPEG segment 0x{marker:02X} at 0x{pos:x}")
            a.truncated = True
            break
        body = pos + 4
        body_end = pos + 2 + seglen
        if body_end > n:
            a.warn(f"truncated JPEG segment 0x{marker:02X} at 0x{pos:x} "
                   f"(needs {seglen}B, only {n - pos - 2}B left)")
            a.truncated = True
            break
        blen = body_end - body
        name = JPEG_MARKERS.get(marker)
        if 0xE0 <= marker <= 0xEF:
            name = f"APP{marker - 0xE0}"
            app_counts[name] = app_counts.get(name, 0) + 1
        a.tree.append(Node(0, pos, seglen + 2, name or f"0x{marker:02X}",
                           f"{seglen} bytes"))

        if 0xE0 <= marker <= 0xEF:
            ident = bytes(data[body:min(body_end, body + 36)])
            if marker == 0xE0 and ident.startswith(b"JFIF\x00") and blen >= 12:
                ver = f"{data[body + 5]}.{data[body + 6]:02d}"
                units = {0: "aspect ratio", 1: "dpi", 2: "dots/cm"}.get(data[body + 7], "?")
                xd = int.from_bytes(data[body + 8:body + 10], "big")
                yd = int.from_bytes(data[body + 10:body + 12], "big")
                a.add("jpeg", "APP0.JFIF_version", ver, pos)
                a.add("jpeg", "APP0.density", f"{xd}x{yd} ({units})", pos)
            elif marker == 0xE0 and ident.startswith(b"JFXX\x00"):
                a.add("jpeg", "APP0.JFXX", "extended JFIF thumbnail block", pos)
            elif marker == 0xE1 and ident.startswith(b"Exif\x00\x00"):
                a.add("jpeg", "APP1.Exif", "EXIF block present", pos,
                      f"{seglen} bytes")
                parse_tiff(a, body + 6, blen - 6, "exif", "EXIF")
            elif marker == 0xE1 and ident.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
                xmp = bytes(data[body + 29:body_end]).decode("utf-8", "replace")
                _extract_xmp(a, xmp, pos)
            elif marker == 0xE2 and ident.startswith(b"ICC_PROFILE\x00") and blen >= 14:
                a.add("jpeg", "APP2.ICC_profile",
                      f"chunk {data[body + 12]}/{data[body + 13]}", pos)
            elif marker == 0xED and ident.startswith(b"Photoshop 3.0\x00") and blen >= 14:
                a.add("jpeg", "APP13.Photoshop", "8BIM resource block", pos)
                parse_iptc(a, body + 14, body_end, pos)
            elif marker == 0xEE and ident.startswith(b"Adobe\x00") and blen >= 12:
                a.add("jpeg", "APP14.Adobe", f"transform={data[body + 11]}", pos)
            elif marker == 0xE3 and ident.startswith(b"http://ns.adobe.com/xmp/extension/"):
                a.add("jpeg", "APP3.XMP_extension", "extended XMP present", pos)
            else:
                a.add("jpeg", f"{name}.raw", printable(bytes(data[body:min(body_end, body + 32)])), pos)

        elif marker == 0xFE:
            a.add("jpeg", "COM.comment",
                  bytes(data[body:body_end]).decode("utf-8", "replace"), pos)

        elif marker in (0xC0, 0xC1, 0xC2) and blen >= 6:
            prec = data[body]
            h = int.from_bytes(data[body + 1:body + 3], "big")
            w = int.from_bytes(data[body + 3:body + 5], "big")
            comps = data[body + 5]
            a.add("jpeg", "SOF.encoding", JPEG_MARKERS.get(marker, str(marker)), pos)
            a.add("jpeg", "SOF.dimensions", f"{w}x{h} ({comps} components)", pos)
            a.add("jpeg", "SOF.precision", f"{prec} bit", pos)

        elif marker == 0xDB:
            a.add("jpeg", "DQT.quantisation_tables",
                  f"{(seglen - 2) // 65} table(s) @8-bit", pos)

        elif marker == 0xC4:
            a.add("jpeg", "DHT.huffman_tables", f"{seglen - 2} bytes", pos)

        elif marker == 0xDD and blen >= 2:
            a.add("jpeg", "DRI.restart_interval",
                  int.from_bytes(data[body:body + 2], "big"), pos)

        pos = body_end

    # --- end of image: is EOI present, and does anything follow it? ---------
    # The walk above stops at SOS, so the entropy-coded data is never read.
    # A JPEG ends with FF D9; inside scan data that pair can only be an EOI
    # (0xFF is always stuffed as FF 00), so a backwards search is safe.
    try:
        eoi = data.rfind(b"\xff\xd9")
    except AttributeError:
        eoi = bytes(data).rfind(b"\xff\xd9")
    if eoi < 0:
        a.flag("MEDIUM", "JPEG has no EOI marker",
               f"No end-of-image marker (FF D9) anywhere in {n:,} bytes. The "
               "file is truncated or its image data is incomplete.")
    else:
        trailing = n - (eoi + 2)
        if trailing > 0:
            a.add("container", "jpeg.trailing_data",
                  f"{trailing} byte(s) after EOI", eoi + 2)
            a.flag("MEDIUM", "Data after JPEG end marker",
                   f"{trailing} byte(s) follow the EOI marker at 0x{eoi:x}. "
                   "This can hide an appended payload.")

    if app_counts:
        a.add("jpeg", "APPn.segment_counts",
              ", ".join(f"{k}x{v}" for k, v in sorted(app_counts.items())))


def parse_iptc(a: Analysis, start, end, base_off):
    data = a.data
    pos = start
    found = False
    IPTC_NAMES = {5: "ObjectName", 25: "Keywords", 40: "SpecialInstructions",
                  55: "DateCreated", 60: "TimeCreated", 65: "OriginatingProgram",
                  80: "By-line", 85: "By-lineTitle", 90: "City",
                  92: "Sub-location", 95: "Province-State", 100: "CountryCode",
                  101: "CountryName", 103: "OriginalTransmissionReference",
                  105: "Headline", 110: "Credit", 115: "Source",
                  116: "CopyrightNotice", 118: "Contact", 120: "Caption",
                  122: "Writer-Editor"}
    while pos + 12 <= end:
        if data[pos:pos + 4] != b"8BIM":
            pos += 1
            continue
        rid = int.from_bytes(data[pos + 4:pos + 6], "big")
        name_len = data[pos + 6]
        p = pos + 7 + name_len
        if p % 2:
            p += 1
        if p + 4 > end:
            break
        size = int.from_bytes(data[p:p + 4], "big")
        body = p + 4
        block_end = min(body + size, end)
        if rid == 0x0404:
            found = True
            q = body
            while q + 5 <= block_end:
                if data[q] != 0x1C:
                    q += 1
                    continue
                ds = data[q + 2]
                ln = int.from_bytes(data[q + 3:q + 5], "big")
                hdr_len = 5
                if ln & 0x8000:
                    ext_bytes = ln & 0x7FFF
                    if ext_bytes == 4 and q + 9 <= block_end:
                        ln = int.from_bytes(data[q + 5:q + 9], "big")
                        hdr_len = 9
                    else:
                        break
                if q + hdr_len + ln > block_end:
                    break
                val = bytes(data[q + hdr_len:q + hdr_len + ln])
                try:
                    txt = val.decode("utf-8")
                except UnicodeDecodeError:
                    txt = val.decode("latin-1", "replace")
                a.add("iptc", f"IPTC.{IPTC_NAMES.get(ds, f'Dataset_{ds}')}", txt, q)
                q += hdr_len + ln
        pos = body + size + (size % 2)
    if not found:
        a.warn("APP13 present but no IPTC-IIM record found")


# --------------------------------------------------------------------------- #
# PNG
# --------------------------------------------------------------------------- #

def parse_png(a: Analysis):
    data = a.data
    pos = 8
    n = len(data)
    bad_crc = 0
    saw_iend = False
    while pos < n:
        if pos + 12 > n:
            a.warn(f"truncated PNG chunk header at 0x{pos:x} ({n - pos} byte(s) left)")
            a.truncated = True
            break
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = bytes(data[pos + 4:pos + 8]).decode("latin-1")
        body = pos + 8
        body_end = body + length
        if body_end + 4 > n:
            a.warn(f"truncated PNG '{ctype}' chunk at 0x{pos:x} "
                   f"(needs {length + 12}B, only {n - pos}B left)")
            a.truncated = True
            break
        crc_stored = int.from_bytes(data[body_end:body_end + 4], "big")
        crc_calc = zlib.crc32(data[pos + 4:body_end]) & 0xFFFFFFFF
        ok = crc_stored == crc_calc
        if not ok:
            bad_crc += 1
        a.tree.append(Node(0, pos, length + 12, ctype,
                           f"{length} bytes, CRC {'OK' if ok else 'MISMATCH'}"))
        if ctype == "IHDR" and length >= 13:
            w = int.from_bytes(data[body:body + 4], "big")
            h = int.from_bytes(data[body + 4:body + 8], "big")
            depth, colour = data[body + 8], data[body + 9]
            a.add("container", "IHDR.dimensions", f"{w}x{h}", pos)
            a.add("container", "IHDR.bit_depth", depth, pos)
            a.add("container", "IHDR.colour_type", colour, pos)
        elif ctype == "tEXt":
            raw = bytes(data[body:body_end])
            k, _, v = raw.partition(b"\x00")
            a.add("container", f"tEXt.{k.decode('latin-1')}",
                  v.decode("latin-1", "replace"), pos)
        elif ctype == "zTXt":
            raw = bytes(data[body:body_end])
            k, _, rest = raw.partition(b"\x00")
            try:
                v = safe_zlib_decompress(rest[1:]).decode("latin-1", "replace")
            except (zlib.error, ValueError) as exc:
                v = f"<decompress failed: {exc}>"
            a.add("container", f"zTXt.{k.decode('latin-1')}", v, pos)
        elif ctype == "iTXt":
            raw = bytes(data[body:body_end])
            k, _, rest = raw.partition(b"\x00")
            comp_flag = rest[0] if len(rest) >= 1 else 0
            rest2 = rest[2:] if len(rest) >= 2 else b""
            lang, _, rest3 = rest2.partition(b"\x00")
            trans, _, text = rest3.partition(b"\x00")
            if comp_flag:
                try:
                    text = safe_zlib_decompress(text)
                except (zlib.error, ValueError):
                    pass
            a.add("container", f"iTXt.{k.decode('latin-1')}",
                  text.decode("utf-8", "replace"), pos,
                  f"lang={lang.decode('latin-1')} translated={trans.decode('utf-8','replace')!r}")
        elif ctype == "eXIf":
            a.add("container", "eXIf.block", f"{length} bytes of TIFF/EXIF", pos)
            parse_tiff(a, body, length, "exif", "EXIF")
        elif ctype == "tIME" and length >= 7:
            y = int.from_bytes(data[body:body + 2], "big")
            mo, d, hh, mm, ss = (data[body + i] for i in range(2, 7))
            a.add("container", "tIME.last_modification",
                  f"{y:04d}-{mo:02d}-{d:02d} {hh:02d}:{mm:02d}:{ss:02d} UTC", pos)
        elif ctype == "pHYs" and length >= 9:
            x = int.from_bytes(data[body:body + 4], "big")
            y = int.from_bytes(data[body + 4:body + 8], "big")
            unit = data[body + 8]
            a.add("container", "pHYs.pixel_dimensions",
                  f"{x}x{y} per metre" if unit == 1 else f"{x}x{y} (aspect)", pos)
        elif ctype in ("iCCP", "gAMA", "sRGB", "cHRM", "bKGD", "sBIT", "PLTE"):
            a.add("container", f"{ctype}.present", f"{length} bytes", pos)
        elif ctype == "IEND":
            a.add("container", "IEND.offset", f"0x{pos:x} (end of file)", pos)
            pos = body_end + 4
            saw_iend = True
            break
        pos = body_end + 4
    trailing = n - pos
    if trailing > 0 and not a.truncated:
        where = ("after the IEND chunk" if saw_iend
                 else "after the last complete chunk - the file has no IEND")
        a.add("container", "trailing_data", f"{trailing} bytes {where}", pos)
        a.flag("MEDIUM", "Trailing data at end of PNG",
               f"{trailing} byte(s) follow the last parsed position at "
               f"0x{pos:x}, {where}. This can hide an appended payload.")
    if bad_crc:
        a.flag("HIGH", "PNG CRC mismatch",
               f"{bad_crc} chunk(s) failed CRC verification - the file may be "
               "corrupted or deliberately altered.")


# --------------------------------------------------------------------------- #
# external tools
# --------------------------------------------------------------------------- #

def which_tools():
    return {t: shutil.which(t) for t in ("ffprobe", "exiftool", "mediainfo")}


def run_ffprobe(a: Analysis, exe):
    cmd = [exe, "-v", "error", "-print_format", "json",
           "-show_format", "-show_streams", "-show_chapters",
           "-show_programs", str(a.path)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (subprocess.TimeoutExpired, OSError) as exc:
        a.warn(f"ffprobe failed: {exc}")
        return False
    if r.returncode != 0:
        a.warn(f"ffprobe: {r.stderr.strip()[:200]}")
        return False
    try:
        a.streams = json.loads(r.stdout or "{}")
    except json.JSONDecodeError:
        a.warn("ffprobe returned unparsable JSON")
        return False
    fmt = a.streams.get("format", {})
    for k, v in fmt.get("tags", {}).items():
        a.add("format", f"format.tags.{k}", v)
    if fmt.get("format_long_name"):
        a.add("format", "format.long_name", fmt["format_long_name"])
    if fmt.get("duration"):
        a.add("format", "format.duration", f"{float(fmt['duration']):.3f}s")
    for idx, st in enumerate(a.streams.get("streams", [])):
        tag = st.get("tags", {})
        codec = st.get("codec_name", "?")
        kind = st.get("codec_type", "?")
        a.add("stream", f"stream[{idx}].index", st.get("index"))
        a.add("stream", f"stream[{idx}].type", kind)
        a.add("stream", f"stream[{idx}].codec", f"{codec} ({st.get('profile', '')})".strip())
        if st.get("width"):
            a.add("stream", f"stream[{idx}].size", f"{st['width']}x{st['height']}")
        if st.get("r_frame_rate"):
            a.add("stream", f"stream[{idx}].frame_rate", st["r_frame_rate"])
        if st.get("sample_rate"):
            a.add("stream", f"stream[{idx}].audio", f"{st['sample_rate']} Hz, "
                  f"{st.get('channels')} ch")
        if st.get("bit_rate"):
            a.add("stream", f"stream[{idx}].bit_rate", st["bit_rate"])
        for sd in st.get("side_data_list", []) or []:
            if "rotation" in sd:
                a.add("stream", f"stream[{idx}].rotation", sd["rotation"])
            if sd.get("side_data_type"):
                a.add("stream", f"stream[{idx}].side_data", sd["side_data_type"])
        for k, v in tag.items():
            a.add("stream", f"stream[{idx}].tags.{k}", v)
    for ch in a.streams.get("chapters", []) or []:
        a.chapters.append(ch)
        a.add("chapter", f"chapter.{ch.get('id')}.start", ch.get("start_time"))
        a.add("chapter", f"chapter.{ch.get('id')}.end", ch.get("end_time"))
        for k, v in (ch.get("tags") or {}).items():
            a.add("chapter", f"chapter.{ch.get('id')}.{k}", v)
    return True


def run_exiftool(a: Analysis, exe):
    try:
        r = subprocess.run([exe, "-j", "-G1", "-a", "-s", str(a.path)],
                           capture_output=True, text=True, timeout=180)
    except (subprocess.TimeoutExpired, OSError) as exc:
        a.warn(f"exiftool failed: {exc}")
        return False
    if r.returncode != 0:
        a.warn(f"exiftool: {r.stderr.strip()[:200]}")
        return False
    try:
        recs = json.loads(r.stdout)
    except json.JSONDecodeError:
        a.warn("exiftool returned unparsable JSON")
        return False
    if not recs:
        return True
    for key, val in recs[0].items():
        if key in ("SourceFile",):
            continue
        if isinstance(val, (list, tuple)):
            val = "; ".join(str(v) for v in val)
        a.exiftool.append((key, str(val)))
    return True


def run_mediainfo(a: Analysis, exe):
    try:
        r = subprocess.run([exe, "--Output=JSON", str(a.path)],
                           capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            a.warn(f"mediainfo: exit {r.returncode}")
            return False
        a.mediainfo = json.loads(r.stdout)
        return True
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
        a.warn(f"mediainfo: {exc}")
        return False


# --------------------------------------------------------------------------- #
# anomaly detection
# --------------------------------------------------------------------------- #

SOFTWARE_FINGERPRINTS = {
    "lavf": "FFmpeg (Lavf muxer) - the file was written or remuxed by FFmpeg",
    "lavc": "FFmpeg (Lavc encoder) - the file was re-encoded",
    "handbrake": "HandBrake transcode",
    "adobe": "Adobe product (Photoshop/Lightroom/Premiere)",
    "gimp": "GIMP image editor",
    "snapseed": "Snapseed mobile editor",
    "inshot": "InShot mobile editor",
    "capcut": "CapCut mobile editor",
    "picasa": "Picasa",
    "windows": "Windows built-in tooling",
    "quicktime": "Apple QuickTime",
    "vlc": "VLC",
    "obs": "OBS Studio capture",
    "imagemagick": "ImageMagick",
    "exiftool": "ExifTool was used on this file",
    "telegram": "Telegram (which strips metadata on send)",
    "whatsapp": "WhatsApp (which strips metadata on send)",
}


def detect_anomalies(a: Analysis, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    stamps = []

    off_orig = parse_tz_offset(a.get("OffsetTimeOriginal"))
    off_dig = parse_tz_offset(a.get("OffsetTimeDigitized"))
    off_dt = parse_tz_offset(a.get("OffsetTime"))

    def grab(label, name_substr, tz=dt.timezone.utc):
        v = a.get(name_substr)
        if v:
            d = parse_iso_dt(v, default_tz=tz or dt.timezone.utc)
            if d:
                stamps.append((label, v, d))
        return v

    grab("container mvhd creation", "mvhd.creation_time")
    grab("container mvhd modification", "mvhd.modification_time")
    grab("container tkhd creation", "tkhd.creation_time")
    grab("MKV DateUTC", "date_utc")
    grab("EXIF DateTimeOriginal", "DateTimeOriginal", tz=off_orig)
    grab("EXIF DateTimeDigitized", "DateTimeDigitized", tz=off_dig)
    grab("EXIF DateTime", "IFD0.DateTime", tz=off_dt)
    grab("XMP CreateDate", "XMP.CreateDate")
    grab("XMP ModifyDate", "XMP.ModifyDate")
    grab("ffprobe creation_time", "format.tags.creation_time")

    # 1. zeroed / epoch timestamps
    for t in a.tags:
        if t.value == "unset" and ("creation_time" in t.name
                                   or "modification_time" in t.name):
            a.flag("MEDIUM", "Zeroed container timestamp",
                   f"{t.name} is 0, the 1904 epoch placeholder that software "
                   "writes when it clears the original date.")
            break
    for label, raw, _ in stamps:
        if "1904-01-01" in str(raw) or "1970-01-01" in str(raw) or "2001-01-01" in str(raw):
            a.flag("MEDIUM", "Zeroed timestamp",
                   f"{label} reads {raw}, which is the epoch placeholder. "
                   "Software commonly writes this to erase the real date.")

    # 2. future timestamps
    for label, raw, d in stamps:
        if d and d > now + dt.timedelta(days=1):
            a.flag("HIGH", "Timestamp in the future",
                   f"{label} = {fmt_utc(d)} is ahead of the analysis time "
                   f"({fmt_utc(now)}). Clock error or deliberate backdating.")

    # 3. creation after modification
    for c_key, m_key, kind in (
        ("mvhd.creation_time", "mvhd.modification_time", "mvhd"),
        ("XMP.CreateDate", "XMP.ModifyDate", "XMP"),
        ("DateTimeOriginal", "IFD0.DateTime", "EXIF"),
    ):
        c, m = a.get(c_key), a.get(m_key)
        if c and m:
            dc = parse_iso_dt(c, default_tz=off_orig if kind == "EXIF" else dt.timezone.utc)
            dm = parse_iso_dt(m, default_tz=off_dt if kind == "EXIF" else dt.timezone.utc)
            if dc and dm and dc > dm:
                a.flag("MEDIUM", f"Creation after modification ({kind})",
                       f"{c_key} ({fmt_utc(dc)}) is later than {m_key} "
                       f"({fmt_utc(dm)}), which a normal capture/encode cannot produce.")

    # 4. container vs EXIF disagreement
    ct = parse_iso_dt(a.get("mvhd.creation_time") or "")
    ex = parse_iso_dt(a.get("DateTimeOriginal") or "", default_tz=off_orig or dt.timezone.utc)
    if ct and ex and abs((ct - ex).total_seconds()) > 86400:
        a.flag("MEDIUM", "Container and EXIF dates disagree",
               f"mvhd creation {fmt_utc(ct)} vs EXIF DateTimeOriginal "
               f"{fmt_utc(ex)} - {abs((ct-ex).days)} day(s) apart. One of them "
               "was rewritten after capture.")

    # 4b. multi-track creation timestamp mismatch (dubbed/spliced tracks)
    tk_times = []
    for t in a.tags:
        if t.name == "tkhd.creation_time" and t.value != "unset":
            dtk = parse_iso_dt(t.value)
            if dtk:
                tk_times.append(dtk)
    if len(tk_times) >= 2 and (max(tk_times) - min(tk_times)).total_seconds() > 300:
        a.flag("MEDIUM", "Track creation timestamps disagree",
               f"Different tracks in this container have creation timestamps "
               f"{fmt_utc(min(tk_times))} vs {fmt_utc(max(tk_times))}, suggesting "
               "a track was dubbed, replaced or muxed later.")

    # 5. file mtime vs embedded date
    try:
        mt = dt.datetime.fromtimestamp(a.path.stat().st_mtime, dt.timezone.utc)
        for label, raw, d in stamps:
            if d and mt < d - dt.timedelta(hours=12):
                a.flag("LOW", "File mtime precedes embedded date",
                       f"Filesystem mtime {fmt_utc(mt)} is earlier than "
                       f"{label} {fmt_utc(d)}. Copy or extraction artefact.")
                break
    except OSError:
        pass

    # 6. software fingerprints
    RUN_ONLY_GROUPS = ("ExifTool:", "System:", "ExifTool_")
    exif_evidence = " ".join(
        str(v) for k, v in a.exiftool
        if not k.startswith(RUN_ONLY_GROUPS)
    )
    haystack = " ".join(
        str(t.value) for t in a.tags
        if any(k in t.name.lower() for k in
               ("software", "encoder", "writingapp", "muxingapp", "tool",
                "handler", "encoded_by", "producer"))
    ) + " " + exif_evidence
    low = haystack.lower()

    def _fp_match(key, text):
        if len(key) < 4:
            return re.search(rf"\b{re.escape(key)}\b", text) is not None
        return key in text

    hits = sorted({desc for key, desc in SOFTWARE_FINGERPRINTS.items()
                   if _fp_match(key, low)})
    for h in hits:
        a.flag("INFO", "Software fingerprint", h)

    # 7. GPS
    gps = exif_gps_decimal(a)
    if gps:
        la, lo = gps
        a.add("exif", "GPS.decimal", f"{la:.6f}, {lo:.6f}")
        if abs(la) < 1e-6 and abs(lo) < 1e-6:
            a.flag("LOW", "Zeroed GPS coordinates (0, 0)",
                   "GPS tags exist but evaluate to 0.000000, 0.000000 (Null Island), "
                   "commonly written when a device has no GPS fix or scrubs location.")
        else:
            a.flag("HIGH", "GPS coordinates present",
                   f"{la:.6f}, {lo:.6f} - https://www.openstreetmap.org/?mlat={la:.6f}"
                   f"&mlon={lo:.6f}#map=16/{la:.6f}/{lo:.6f}")

    # 8. device identity
    make, model = a.get("IFD0.Make"), a.get("IFD0.Model")
    if make or model:
        a.flag("INFO", "Capture device",
               f"Make={make or '?'} Model={model or '?'}")
    serial = a.get("BodySerialNumber") or a.get("CameraOwnerName")
    if serial:
        a.flag("HIGH", "Device serial / owner name",
               f"{serial} - links this file to a specific device or person.")

    # 9. stripping indicators
    has_exif = any(t.group == "exif" for t in a.tags)
    KNOWN = ("jpeg", "png", "isobmff", "mp4", "mov", "3gp", "m4a",
             "matroska", "tiff")
    if not a.parsed and a.container in KNOWN:
        a.flag("MEDIUM", "Container could not be parsed completely",
               f"This looks like a {a.container} file but the built-in parser "
               "stopped early (truncated or malformed structure), so missing "
               "tags are unknown rather than proven absent.")
    if a.parsed and a.container in ("isobmff", "mp4", "mov", "3gp", "m4a"):
        ilst = [t for t in a.tags
                if (t.name.startswith("ilst.") or t.name.startswith("udta."))
                and not t.name.endswith(".type")]
        user_tags = [t for t in ilst if not any(
            k in t.name for k in ("Encoding tool", "Encoded by", "Encoder"))]
        has_xmp = any(t.group == "xmp" for t in a.tags)
        if not user_tags and not has_xmp:
            a.flag("MEDIUM", "No user metadata in MP4/MOV",
                   f"{len(ilst)} metadata tag(s) found and none carries user data "
                   "(title, artist, date, GPS). Cameras and phones normally "
                   "write some; absence points to stripping or a remux.")
        enc = a.get("ilst.Encoding tool") or a.get("ilst.Encoded by")
        if enc and "lavf" in str(enc).lower():
            a.flag("MEDIUM", "Rewritten by FFmpeg",
                   f"Encoding tool = {enc}. The file passed through a "
                   "re-mux/transcode after the original was created.")
        if a.get("ilst.GPS coordinates"):
            a.flag("HIGH", "QuickTime GPS tag present",
                   f"\xa9xyz = {a.get('ilst.GPS coordinates')}")
    if a.parsed and a.container == "jpeg" and not has_exif:
        block = [t for t in a.tags if t.name.startswith("APP1.Exif")]
        if block:
            a.flag("MEDIUM", "EXIF block present but unreadable",
                   "An APP1/EXIF segment exists but its TIFF header could not be "
                   "walked, so no tags were extracted. This is a parser "
                   "limitation, not evidence of stripping.")
        else:
            a.flag("MEDIUM", "JPEG without EXIF",
                   "No APP1/EXIF block. Most cameras and phones write one; its "
                   "absence points to editing, screenshotting or deliberate "
                   "stripping.")
    if a.parsed and a.container == "matroska" and not a.get("WritingApp"):
        a.flag("LOW", "No WritingApp in MKV",
               "WritingApp is missing from the Segment Info - unusual for any "
               "normal muxer.")

    # 10. thumbnails and embedded payloads
    if a.get("JPEGInterchangeFormat"):
        a.flag("INFO", "Embedded EXIF thumbnail",
               "A reduced-size copy of the original image is stored inside the "
               "file and can survive later crops.")

    # 12. rotation / display matrix (from ffprobe side_data OR built-in tkhd matrix)
    rot = a.get("rotation") or a.get("tkhd.rotation")
    if rot and str(rot) not in ("0", "0.0"):
        a.flag("INFO", "Display matrix rotation",
               f"{rot} degrees - some players ignore this and show the frame "
               "rotated, so screenshots can differ from the file.")

    a.anomalies.sort(key=lambda x: {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}[x.severity])


def build_timeline(a: Analysis):
    rows = []
    off_orig = parse_tz_offset(a.get("OffsetTimeOriginal"))
    off_dig = parse_tz_offset(a.get("OffsetTimeDigitized"))
    off_dt = parse_tz_offset(a.get("OffsetTime"))
    for t in a.tags:
        low = t.name.lower()
        if not any(k in low for k in ("date", "time", "created", "modified")):
            continue
        if "offsettime" in low or "subsectime" in low:
            continue
        tz = dt.timezone.utc
        if t.name.endswith("DateTimeOriginal"):
            tz = off_orig or dt.timezone.utc
        elif t.name.endswith("DateTimeDigitized"):
            tz = off_dig or dt.timezone.utc
        elif t.name == "IFD0.DateTime":
            tz = off_dt or dt.timezone.utc
        d = parse_iso_dt(t.value, default_tz=tz)
        if d:
            rows.append((t.group, t.name, t.value, d))
    rows.sort(key=lambda r: r[3])
    return rows


# --------------------------------------------------------------------------- #
# analysis driver
# --------------------------------------------------------------------------- #

def analyse(path: Path, use_tools=True, deep=True) -> Analysis:
    a = Analysis(path=path)
    try:
        st = path.stat()
    except OSError as exc:
        raise SystemExit(f"Cannot read {path}: {exc}")
    a.size = st.st_size
    if a.size == 0:
        a.warn("file is empty")
        return a

    try:
        f = open(path, "rb")
    except OSError as exc:
        raise SystemExit(f"Cannot read {path}: {exc}")
    with f:
        head = f.read(16)
        a.container = sniff_container(head)
        try:
            a.data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError) as exc:
            # /storage/emulated/0 on Android refuses mmap; read on demand instead
            # so the parsers still run. Never skip parsing silently.
            reason = getattr(exc, "strerror", None) or str(exc)
            try:
                a.data = FileWindow(path)
                a.warn(f"mmap unavailable ({reason}) - using buffered reads; "
                       "parsers ran normally")
            except OSError as exc2:
                a.data = None
                a.warn(f"cannot read file for parsing: {exc2}")
        if a.data is not None:
            parsers = {
                "isobmff": ("ISO-BMFF", parse_mp4),
                "matroska": ("EBML", parse_ebml),
                "jpeg": ("JPEG", parse_jpeg),
                "png": ("PNG", parse_png),
                "tiff": ("TIFF", lambda x: parse_tiff(x, 0, a.size)),
            }
            entry = parsers.get(a.container)
            if entry:
                label, parser = entry
                try:
                    parser(a)
                    a.parsed = not a.truncated
                except Exception as exc:
                    # one corrupt file must never kill the run
                    a.parsed = False
                    a.warn(f"{label} parser failed: {type(exc).__name__}: {exc}")
                    a.flag("MEDIUM", f"{label} parser could not finish",
                           f"The {label} parser stopped with "
                           f"{type(exc).__name__}: {exc}. Structure and tag "
                           "output for this file is incomplete - treat the "
                           "missing sections as unknown, not as absent.")
            else:
                a.add("container", "note",
                      f"no dedicated parser for '{a.container}' - "
                      "relying on ffprobe/exiftool")

    a.hashes = hash_file(path)
    available = which_tools()
    a.tools = {name: None for name in available}
    if use_tools and deep:
        for name, runner in (("ffprobe", run_ffprobe),
                             ("exiftool", run_exiftool),
                             ("mediainfo", run_mediainfo)):
            exe = available.get(name)
            if not exe:
                continue
            if runner(a, exe):
                a.tools[name] = exe
    file_facts(a)
    detect_anomalies(a)
    return a


def close(a: Analysis):
    if a.data is not None and hasattr(a.data, "close"):
        try:
            a.data.close()
        except (BufferError, ValueError, OSError):
            pass
        a.data = None


# --------------------------------------------------------------------------- #
# terminal output
# --------------------------------------------------------------------------- #

def hr(ch="=", n=78):
    return ch * n


def print_analysis(a: Analysis, mode="full"):
    print()
    print(C.bold(hr()))
    print(C.bold(" METAPROB REPORT"))
    print(C.bold(hr()))
    print(f" File      : {a.path}")
    print(f" Container : {a.container}")
    print(f" Size      : {a.size:,} bytes ({human_size(a.size)})")
    print(f" Analysed  : {a.started.strftime('%Y-%m-%d %H:%M:%S')} IST")
    if a.hashes:
        print(f" SHA-256   : {a.hashes['sha256']}")
        print(f" SHA-1     : {a.hashes['sha1']}")
        print(f" MD5       : {a.hashes['md5']}")
    tools_on = [k for k, v in a.tools.items() if v]
    print(f" Tools     : built-in parsers"
          + (f" + {', '.join(tools_on)}" if tools_on
             else " (no external tools used)"))

    if a.anomalies:
        print()
        print(C.bold(f" KEY FINDINGS ({len(a.anomalies)})"))
        print(hr("-"))
        for an in a.anomalies:
            colour = {"HIGH": C.red, "MEDIUM": C.yellow,
                      "LOW": C.cyan, "INFO": C.dim}[an.severity]
            print(f" [{colour(an.severity)}] {C.bold(an.title)}")
            for line in wrap(an.detail, 72):
                print(f"        {line}")
    else:
        print()
        print(C.green(" No anomalies detected."))

    if a.warnings:
        print()
        print(C.yellow(f" PARSER NOTES ({len(a.warnings)})"))
        for w in a.warnings:
            print(f"   - {w}")

    if mode in ("full", "structure") and a.tree:
        print()
        print(C.bold(f" CONTAINER STRUCTURE ({len(a.tree)} nodes)"))
        print(hr("-"))
        for node in a.tree[:MAX_TREE_NODES]:
            indent = "  " * min(node.depth, MAX_TREE_DEPTH)
            print(f" {indent}{safe_text(node.label):<18} 0x{node.offset:08x} "
                  f"{node.size:>9,}B  {C.dim(clip(node.detail, 70))}")

    if mode in ("full", "tags") and a.tags:
        groups = {}
        for t in a.tags:
            groups.setdefault(t.group, []).append(t)
        print()
        print(C.bold(f" TAGS ({len(a.tags)})"))
        for g in ("container", "format", "stream", "exif", "xmp", "iptc",
                  "jpeg", "chapter", "file"):
            if g not in groups:
                continue
            print()
            print(C.bold(f"  [{g}] {len(groups[g])} tags"))
            print(hr("-"))
            for t in groups[g]:
                val = clip(t.value, 160)
                print(f"   {t.name:<44} {val}")
                if t.note:
                    print(f"   {'':<44} {C.dim(clip(t.note, 100))}")

    if a.exiftool and mode == "full":
        print()
        print(C.bold(f" EXIFTOOL CROSS-CHECK ({len(a.exiftool)} entries)"))
        print(hr("-"))
        for k, v in a.exiftool:
            print(f"   {k:<44} {clip(v, 160)}")

    print()
    print(C.dim(" Read-only analysis. Re-run the hash to prove the file is unchanged."))
    print(C.dim(f" metaprob.py v{VERSION}  ({BUILD})"))


def wrap(text, width):
    words = str(text).split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines or [""]


# --------------------------------------------------------------------------- #
# report writers
# --------------------------------------------------------------------------- #

def md_escape(s):
    return safe_text(s).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def write_markdown(a: Analysis, out: Path, case_id="", analyst=""):
    L = []
    L.append(f"# Metaprob report — `{a.path.name}`\n")
    L.append(f"| Field | Value |")
    L.append(f"|---|---|")
    L.append(f"| Case reference | {md_escape(case_id or '(not supplied)')} |")
    L.append(f"| Analyst | {md_escape(analyst or '(not supplied)')} |")
    L.append(f"| File | `{a.path}` |")
    L.append(f"| Container | {a.container} |")
    L.append(f"| Size | {a.size:,} bytes ({human_size(a.size)}) |")
    L.append(f"| Analysed | {a.started.strftime('%Y-%m-%d %H:%M:%S')} IST |")
    tools_on = [k for k, v in a.tools.items() if v]
    L.append(f"| Tools | built-in parsers"
             + (f"; {', '.join(tools_on)}" if tools_on
                else "; no external tools used") + " |")
    L.append(f"| Tool version | metaprob.py {VERSION} ({BUILD}) |")
    L.append("")

    L.append("## 1. Integrity\n")
    L.append("| Algorithm | Digest |")
    L.append("|---|---|")
    for k in ("sha256", "sha1", "md5"):
        if k in a.hashes:
            L.append(f"| {k.upper()} | `{a.hashes[k]}` |")
    L.append("")
    L.append("The file was opened read-only for the whole analysis. To prove it "
             "was not altered, re-run the same hash and compare:\n")
    L.append("```")
    L.append(f"sha256sum \"{a.path}\"")
    L.append("```\n")

    L.append(f"## 2. Key findings ({len(a.anomalies)})\n")
    if a.anomalies:
        for an in a.anomalies:
            L.append(f"**[{an.severity}] {an.title}** — {an.detail}\n")
    else:
        L.append("No anomalies detected by the checks in section 6.\n")

    if a.warnings:
        L.append("### Parser notes\n")
        for w in a.warnings:
            L.append(f"- {w}")
        L.append("")

    L.append("## 3. Container structure\n")
    if a.tree:
        L.append("| Offset | Size | Depth | Element | Detail |")
        L.append("|---|---|---|---|---|")
        for n in a.tree[:MAX_TREE_NODES]:
            L.append(f"| `0x{n.offset:08x}` | {n.size:,} | {n.depth} | "
                     f"{md_escape(n.label)} | {md_escape(clip(n.detail, 120))} |")
    else:
        L.append("_No structural parser for this container; see the tag tables._")
    L.append("")

    L.append(f"## 4. All tags ({len(a.tags)})\n")
    groups = {}
    for t in a.tags:
        groups.setdefault(t.group, []).append(t)
    for g in ("file", "container", "format", "stream", "exif", "xmp", "iptc",
              "jpeg", "chapter"):
        if g not in groups:
            continue
        L.append(f"### {g} ({len(groups[g])})\n")
        L.append("| Tag | Value | Offset | Note |")
        L.append("|---|---|---|---|")
        for t in groups[g]:
            off = f"`0x{t.offset:x}`" if t.offset is not None else ""
            L.append(f"| {md_escape(t.name)} | {md_escape(clip(t.value, 300))} "
                     f"| {off} | {md_escape(clip(t.note, 120))} |")
        L.append("")

    if a.exiftool:
        L.append(f"### exiftool cross-check ({len(a.exiftool)})\n")
        L.append("| Key | Value |")
        L.append("|---|---|")
        for k, v in a.exiftool:
            L.append(f"| {md_escape(k)} | {md_escape(clip(v, 300))} |")
        L.append("")

    L.append("## 5. Timeline\n")
    rows = build_timeline(a)
    if rows:
        L.append("| Timestamp (UTC) | Timestamp (IST) | Source tag | Raw value |")
        L.append("|---|---|---|---|")
        for group, name, raw, d in rows:
            L.append(f"| {d.strftime('%Y-%m-%d %H:%M:%S')} | "
                     f"{d.astimezone(IST).strftime('%Y-%m-%d %H:%M:%S')} | "
                     f"{md_escape(name)} | {md_escape(clip(raw, 60))} |")
    else:
        L.append("_No parseable timestamps found._")
    L.append("")

    L.append("## 6. Method and limitations\n")
    L.append("- Every read was done with the file opened `rb` and, where "
             "possible, mapped read-only; nothing is written to the source.")
    L.append("- Hashes are computed over the whole file, so they cover any "
             "appended payload, not just the container.")
    L.append("- Offsets are byte offsets from the start of the file.")
    L.append("- Timestamps are shown in UTC and IST (UTC+05:30). Where EXIF "
             "provides an OffsetTime tag it is applied; otherwise bare EXIF "
             "local timestamps are reported as written and assumed UTC.")
    L.append("- Absence of a tag is not proof of absence in the original: "
             "stripping, remuxing and messaging apps all remove metadata.")
    L.append("- This tool reports what the file says. It does not authenticate "
             "the content or prove who created it.\n")

    out.write_text("\n".join(L), encoding="utf-8")
    return out


HTML_CSS = """
:root{--ink:#16181d;--muted:#5d6470;--line:#dfe3ea;--bg:#fff;--hi:#b3261e;
--med:#a5620a;--low:#1a6b8f;--info:#5d6470;--accent:#1f4e79;}
*{box-sizing:border-box}
body{font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,
"Helvetica Neue",Arial,sans-serif;color:var(--ink);background:var(--bg);
margin:0;padding:32px 20px 64px;max-width:1080px;margin-inline:auto}
h1{font-size:24px;margin:0 0 4px;letter-spacing:-.01em}
h2{font-size:17px;margin:34px 0 10px;padding-bottom:6px;
border-bottom:2px solid var(--line);color:var(--accent)}
h3{font-size:14px;margin:22px 0 8px;color:var(--muted);
text-transform:uppercase;letter-spacing:.06em}
.sub{color:var(--muted);font-size:13px;margin-bottom:20px}
table{border-collapse:collapse;width:100%;margin:8px 0 4px;font-size:13px}
th{text-align:left;font-weight:600;background:#f5f7fa;border-bottom:2px solid var(--line);
padding:7px 9px}
td{border-bottom:1px solid var(--line);padding:6px 9px;vertical-align:top;
word-break:break-word}
tr:hover td{background:#fafbfd}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
font-size:12.5px}
.finding{border-left:4px solid var(--info);background:#fafbfd;padding:10px 14px;
margin:8px 0;border-radius:0 4px 4px 0}
.finding.HIGH{border-color:var(--hi)}.finding.MEDIUM{border-color:var(--med)}
.finding.LOW{border-color:var(--low)}
.sev{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.06em;
padding:2px 7px;border-radius:3px;color:#fff;background:var(--info);
margin-right:8px;vertical-align:1px}
.HIGH .sev{background:var(--hi)}.MEDIUM .sev{background:var(--med)}
.LOW .sev{background:var(--low)}
.ftitle{font-weight:600}
.fdetail{color:#333;margin-top:3px;overflow-wrap:anywhere}
.hash{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;
background:#f5f7fa;padding:2px 6px;border-radius:3px;word-break:break-all}
.tree{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;
white-space:pre;overflow-x:auto;max-width:100%;background:#fafbfd;
border:1px solid var(--line);padding:12px;border-radius:4px;line-height:1.5}
.note{color:var(--muted);font-size:12.5px}
ul{padding-left:20px}li{margin:4px 0}
footer{margin-top:40px;padding-top:14px;border-top:1px solid var(--line);
color:var(--muted);font-size:12px}
@media print{body{padding:0;max-width:none}h2{page-break-after:avoid}
tr{page-break-inside:avoid}.tree{white-space:pre-wrap}}
"""


def write_html(a: Analysis, out: Path, case_id="", analyst=""):
    e = lambda v: html.escape(safe_text(v))
    parts = [f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
             "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
             f"<title>Metaprob — {e(a.path.name)}</title>",
             f"<style>{HTML_CSS}</style></head><body>"]
    parts.append(f"<h1>Metaprob report</h1>")
    parts.append(f"<div class=\"sub\"><span class=\"mono\">{e(str(a.path))}</span></div>")

    parts.append("<table>")
    rows = [("Case reference", case_id or "(not supplied)"),
            ("Analyst", analyst or "(not supplied)"),
            ("Container", a.container),
            ("Size", f"{a.size:,} bytes ({human_size(a.size)})"),
            ("Analysed", a.started.strftime("%Y-%m-%d %H:%M:%S") + " IST"),
            ("Tools", "built-in parsers" +
             (f"; {', '.join(k for k, v in a.tools.items() if v)}"
              if any(a.tools.values()) else "; no external tools used")),
            ("Tool version", f"metaprob.py {VERSION} ({BUILD})")]
    for k, v in rows:
        parts.append(f"<tr><th style=\"width:180px\">{e(k)}</th><td>{e(str(v))}</td></tr>")
    parts.append("</table>")

    parts.append("<h2>1. Integrity</h2><table>")
    for k in ("sha256", "sha1", "md5"):
        if k in a.hashes:
            parts.append(f"<tr><th style=\"width:180px\">{k.upper()}</th>"
                         f"<td><span class=\"hash\">{e(a.hashes[k])}</span></td></tr>")
    parts.append("</table>")
    parts.append("<p class=\"note\">The file was opened read-only throughout. "
                 "Re-run <code>sha256sum</code> on the original to prove it is "
                 "unchanged.</p>")

    parts.append(f"<h2>2. Key findings ({len(a.anomalies)})</h2>")
    if a.anomalies:
        for an in a.anomalies:
            parts.append(
                f"<div class=\"finding {an.severity}\"><span class=\"sev\">"
                f"{an.severity}</span><span class=\"ftitle\">{e(an.title)}</span>"
                f"<div class=\"fdetail\">{e(an.detail)}</div></div>")
    else:
        parts.append("<p class=\"note\">No anomalies detected by the automated checks.</p>")

    if a.warnings:
        parts.append("<h3>Parser notes</h3><ul>")
        for w in a.warnings:
            parts.append(f"<li>{e(w)}</li>")
        parts.append("</ul>")

    parts.append("<h2>3. Container structure</h2>")
    if a.tree:
        lines = []
        for n in a.tree[:MAX_TREE_NODES]:
            indent = "  " * min(n.depth, MAX_TREE_DEPTH)
            lines.append(f"{indent}{n.label:<10} 0x{n.offset:08x} "
                         f"{n.size:>10,}B  {clip(n.detail, 90)}")
        parts.append(f"<div class=\"tree\">{e(chr(10).join(lines))}</div>")
    else:
        parts.append("<p class=\"note\">No structural parser for this container.</p>")

    parts.append(f"<h2>4. All tags ({len(a.tags)})</h2>")
    groups = {}
    for t in a.tags:
        groups.setdefault(t.group, []).append(t)
    for g in ("file", "container", "format", "stream", "exif", "xmp", "iptc",
              "jpeg", "chapter"):
        if g not in groups:
            continue
        parts.append(f"<h3>{e(g)} — {len(groups[g])}</h3><table>")
        parts.append("<tr><th style=\"width:34%\">Tag</th><th>Value</th>"
                     "<th style=\"width:90px\">Offset</th></tr>")
        for t in groups[g]:
            off = f"0x{t.offset:x}" if t.offset is not None else ""
            note = f"<div class=\"note\">{e(clip(t.note, 120))}</div>" if t.note else ""
            parts.append(f"<tr><td class=\"mono\">{e(t.name)}</td>"
                         f"<td class=\"mono\">{e(clip(t.value, 300))}{note}</td>"
                         f"<td class=\"mono\">{off}</td></tr>")
        parts.append("</table>")

    if a.exiftool:
        parts.append(f"<h3>exiftool cross-check — {len(a.exiftool)}</h3><table>")
        parts.append("<tr><th style=\"width:34%\">Key</th><th>Value</th></tr>")
        for k, v in a.exiftool:
            parts.append(f"<tr><td class=\"mono\">{e(k)}</td>"
                         f"<td class=\"mono\">{e(clip(v, 300))}</td></tr>")
        parts.append("</table>")

    parts.append("<h2>5. Timeline</h2>")
    rows = build_timeline(a)
    if rows:
        parts.append("<table><tr><th>UTC</th><th>IST</th><th>Source</th>"
                     "<th>Raw value</th></tr>")
        for group, name, raw, d in rows:
            parts.append(f"<tr><td class=\"mono\">"
                         f"{d.strftime('%Y-%m-%d %H:%M:%S')}</td>"
                         f"<td class=\"mono\">{d.astimezone(IST).strftime('%Y-%m-%d %H:%M:%S')}</td>"
                         f"<td class=\"mono\">{e(name)}</td>"
                         f"<td class=\"mono\">{e(clip(raw, 60))}</td></tr>")
        parts.append("</table>")
    else:
        parts.append("<p class=\"note\">No parseable timestamps found.</p>")

    parts.append("<h2>6. Method and limitations</h2><ul>")
    for item in (
        "The source file is only ever read; nothing is written to the file.",
        "Hashes cover the entire file, including any appended payload.",
        "Offsets are byte offsets from the start of the file.",
        "Timestamps are shown in UTC and IST (UTC+05:30). Where EXIF "
        "provides an OffsetTime tag it is applied; otherwise bare EXIF "
        "local values are reported as written.",
        "A missing tag is not proof it never existed — stripping, remuxing "
        "and messaging apps all remove metadata.",
        "This report records what the file says. It does not authenticate "
        "content or establish who created it.",
    ):
        parts.append(f"<li>{e(item)}</li>")
    parts.append("</ul>")

    parts.append(f"<footer>metaprob.py v{VERSION} · build {BUILD} · "
                 f"generated {a.started.strftime('%Y-%m-%d %H:%M:%S')} IST</footer>")
    parts.append("</body></html>")
    out.write_text("".join(parts), encoding="utf-8")
    return out


def save_reports(a: Analysis, outdir: Path, case_id="", analyst=""):
    try:
        outdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"Cannot create report folder {outdir}: {exc}")
    stamp = a.started.strftime("%Y%m%d-%H%M%S")
    base = f"{a.path.stem}_meta_{stamp}"
    n = 1
    while (outdir / f"{base}.md").exists() or (outdir / f"{base}.html").exists():
        n += 1
        base = f"{a.path.stem}_meta_{stamp}-{n}"   # never overwrite a report
    try:
        md = write_markdown(a, outdir / f"{base}.md", case_id, analyst)
        ht = write_html(a, outdir / f"{base}.html", case_id, analyst)
    except OSError as exc:
        raise SystemExit(f"Cannot write report into {outdir}: {exc}")
    return md, ht


# --------------------------------------------------------------------------- #
# compare
# --------------------------------------------------------------------------- #

def compare(a1: Analysis, a2: Analysis):
    # these change on any copy and are not metadata of the media itself
    VOLATILE = ("Accessed (atime)", "Changed (ctime/inode)", "Inode",
                "Path", "Name")

    def flat(a):
        out = {}
        counts = {}
        for t in a.tags:
            if t.group == "file" and t.name in VOLATILE:
                continue
            base_k = (t.group, t.name)
            idx = counts.get(base_k, 0) + 1
            counts[base_k] = idx
            key = base_k if idx == 1 else (t.group, f"{t.name} [{idx}]")
            out[key] = t.value
        return out

    f1, f2 = flat(a1), flat(a2)
    keys = sorted(set(f1) | set(f2))
    print()
    print(C.bold(f" COMPARISON  {a1.path.name}  vs  {a2.path.name}"))
    print(hr())
    print(f" {'TAG':<52} {'FILE A':<28} {'FILE B'}")
    print(hr("-"))
    diffs = 0
    for k in keys:
        v1, v2 = f1.get(k, ""), f2.get(k, "")
        if v1 == v2:
            continue
        diffs += 1
        label = f"{k[0]}.{k[1]}"
        print(f" {clip(label, 50):<52} {clip(v1, 26):<28} {clip(v2, 40)}")
    print(hr("-"))
    print(f" {diffs} differing tag(s), {len(keys)} compared")
    h1, h2 = a1.hashes.get("sha256"), a2.hashes.get("sha256")
    print(f" SHA-256 identical: {C.green('yes') if h1 == h2 else C.red('no')}")


# --------------------------------------------------------------------------- #
# menu
# --------------------------------------------------------------------------- #

def ask(prompt):
    try:
        return input(prompt).strip().strip("'\"")
    except (KeyboardInterrupt, EOFError):
        return "q"


def ask_path(prompt="File path (or 'q' to cancel): "):
    raw = ask(prompt)
    if raw.lower() in ("q", ""):
        return None
    p = Path(raw).expanduser().resolve()
    if not p.is_file():
        print(f" Not a file: {p}")
        return None
    return p


def menu():
    ctx = {"case": "", "analyst": os.environ.get("USER", ""), "outdir": Path.cwd() / "meta-reports"}
    while True:
        clear_screen()
        print(C.bold(hr()))
        print(C.bold("   metaprob.py   deep metadata / container forensics"))
        print(C.bold(hr()))
        print(f"   evidence reads are read-only · v{VERSION}")
        print()
        print("   1. Analyse a file (full report to terminal)")
        print("   2. Analyse a file and write Markdown + HTML report")
        print("   3. Analyse a folder (batch reports + index)")
        print("   4. Hashes / integrity only")
        print("   5. Container structure only")
        print("   6. Raw tag dump only")
        print("   7. Compare two files")
        print("   8. Settings (case reference, analyst, output folder)")
        print("   0. Exit")
        print(hr())
        print(C.dim(f"   case='{ctx['case'] or '-'}'  analyst='{ctx['analyst'] or '-'}'"
                    f"  output='{ctx['outdir']}'"))
        choice = ask("\n Select an option: ")
        if choice == "0":
            print(" Exiting.")
            return
        if choice == "1":
            p = ask_path()
            if p:
                a = analyse(p)
                print_analysis(a, "full")
                close(a)
        elif choice == "2":
            p = ask_path()
            if p:
                a = analyse(p)
                print_analysis(a, "full")
                md, ht = save_reports(a, ctx["outdir"], ctx["case"], ctx["analyst"])
                print(C.green(f"\n Markdown: {md}"))
                print(C.green(f" HTML    : {ht}"))
                close(a)
        elif choice == "3":
            raw = ask(" Folder path: ")
            if not raw or raw.lower() == "q":
                continue
            folder = Path(raw).expanduser().resolve()
            if not folder.is_dir():
                print(f" Not a folder: {folder}")
            else:
                files = sorted(f for f in folder.rglob("*") if f.is_file()
                               and f.suffix.lower() in
                               {".mp4", ".mov", ".m4v", ".mkv", ".webm", ".avi",
                                ".jpg", ".jpeg", ".png", ".tif", ".tiff", ".3gp",
                                ".m4a", ".mp3", ".wav", ".heic", ".heif", ".avif",
                                ".webp", ".gif"})
                print(f" {len(files)} candidate file(s)")
                index = []
                failed = []
                for i, f in enumerate(files, 1):
                    print(f" [{i}/{len(files)}] {f.name} ...", end=" ", flush=True)
                    a = None
                    try:
                        a = analyse(f)
                        md, ht = save_reports(a, ctx["outdir"], ctx["case"], ctx["analyst"])
                        print(C.green(f"{len(a.anomalies)} finding(s)"))
                        index.append((f, a, md, ht))
                    except SystemExit as exc:      # unreadable / missing
                        print(C.red(str(exc)))
                        failed.append((f.name, str(exc)))
                    except Exception as exc:       # never abandon the folder
                        print(C.red(f"failed: {type(exc).__name__}: {exc}"))
                        failed.append((f.name, f"{type(exc).__name__}: {exc}"))
                    finally:
                        if a is not None:
                            close(a)
                if index:
                    idx = ctx["outdir"] / "index.md"
                    lines = [f"# Batch index\n",
                             f"{len(index)} file(s), generated "
                             f"{dt.datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S')} IST\n",
                             "| File | SHA-256 | Findings | Report |",
                             "|---|---|---|---|"]
                    for f, a, md, ht in index:
                        lines.append(f"| `{f.name}` | `{a.hashes.get('sha256','')[:32]}...` "
                                     f"| {len(a.anomalies)} | [{md.name}]({md.name}) |")
                    if failed:
                        lines.append("")
                        lines.append("## Failed to analyse\n")
                        for name, why in failed:
                            lines.append(f"- `{name}` — {why}")
                    idx.write_text("\n".join(lines), encoding="utf-8")
                    print(C.green(f"\n Index: {idx}"))
                if failed:
                    print(C.yellow(f" {len(failed)} file(s) failed; see index.md"))
        elif choice == "4":
            p = ask_path()
            if p:
                a = Analysis(path=p)
                a.size = p.stat().st_size
                a.hashes = hash_file(p)
                a.started = dt.datetime.now(IST)
                print()
                print(C.bold(f" {p.name}"))
                print(hr())
                print(f" Size    : {a.size:,} bytes ({human_size(a.size)})")
                for k in ("sha256", "sha1", "md5"):
                    print(f" {k.upper():<8}: {a.hashes[k]}")
                st = p.stat()
                for label, ts in (("mtime", st.st_mtime), ("atime", st.st_atime),
                                  ("ctime", st.st_ctime)):
                    d = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
                    print(f" {label:<8}: {fmt_utc(d)}  |  {fmt_ist(d)}")
        elif choice == "5":
            p = ask_path()
            if p:
                a = analyse(p)
                print_analysis(a, "structure")
                close(a)
        elif choice == "6":
            p = ask_path()
            if p:
                a = analyse(p)
                print_analysis(a, "tags")
                close(a)
        elif choice == "7":
            p1 = ask_path(" First file: ")
            if not p1:
                continue
            p2 = ask_path(" Second file: ")
            if not p2:
                continue
            a1, a2 = analyse(p1, deep=True), analyse(p2, deep=True)
            compare(a1, a2)
            close(a1)
            close(a2)
        elif choice == "8":
            ctx["case"] = ask(f" Case reference [{ctx['case']}]: ") or ctx["case"]
            ctx["analyst"] = ask(f" Analyst [{ctx['analyst']}]: ") or ctx["analyst"]
            raw = ask(f" Output folder [{ctx['outdir']}]: ")
            if raw:
                ctx["outdir"] = Path(raw).expanduser().resolve()
        else:
            print(" Invalid option.")
        try:
            input(C.dim("\n Press Enter to return to menu..."))
        except (KeyboardInterrupt, EOFError):
            print("\n Exiting.")
            return


# --------------------------------------------------------------------------- #
# cli
# --------------------------------------------------------------------------- #

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Read-only deep metadata / container forensics.",
        epilog="With no arguments it starts the interactive menu.")
    ap.add_argument("path", nargs="?", help="file to analyse")
    ap.add_argument("-o", "--out", help="write .md and .html reports into this folder")
    ap.add_argument("--case", default="", help="case reference for the report header")
    ap.add_argument("--analyst", default=os.environ.get("USER", ""),
                    help="analyst name for the report header")
    ap.add_argument("--mode", default="full",
                    choices=["full", "structure", "tags", "hashes"],
                    help="what to print to the terminal (default: full)")
    ap.add_argument("--no-tools", action="store_true",
                    help="skip ffprobe/exiftool/mediainfo even if installed")
    ap.add_argument("--version", action="store_true", help="print version and exit")
    args = ap.parse_args(argv)

    if args.version:
        print(f"metaprob.py {VERSION} (build {BUILD})")
        return 0

    if not args.path:
        try:
            menu()
        except KeyboardInterrupt:
            print("\n Exiting.")
        return 0

    p = Path(args.path).expanduser().resolve()
    if not p.is_file():
        print(f"Not a file: {p}", file=sys.stderr)
        return 2

    if args.mode == "hashes":
        a = Analysis(path=p)
        a.size = p.stat().st_size
        a.hashes = hash_file(p)
        a.started = dt.datetime.now(IST)
        print(f"{p.name}: {a.size:,} bytes")
        for k in ("sha256", "sha1", "md5"):
            print(f"{k.upper()}: {a.hashes[k]}")
        return 0

    a = analyse(p, use_tools=not args.no_tools)
    print_analysis(a, args.mode)
    if args.out:
        md, ht = save_reports(a, Path(args.out).expanduser().resolve(),
                              args.case, args.analyst)
        print(C.green(f"\nMarkdown: {md}"))
        print(C.green(f"HTML    : {ht}"))
    close(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
