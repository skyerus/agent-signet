"""Trusted human voice-attachment validation, compression, and ephemeral SHA-256 transcription cache.

Security & privacy invariants:
  - Audio attachments are admitted ONLY from verified human-authored transcript records
    (`USER_INPUT` with `source == "USER_EXPLICIT"` or trusted user-role content blocks),
    never from tool outputs, assistant messages, or untrusted webpages.
  - Transcription runs strictly inside the trusted Signet boundary (Local Guard / Hub daemon),
    never supplied by the untrusted coding agent.
  - Transcripts are kept strictly in bounded ephemeral RAM (TTL-enforced LRU keyed by SHA-256);
    no plaintext chat or voice transcripts are ever persisted to SQLite.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

MAX_AUDIO_BYTES = 16 * 1024 * 1024
MAX_INLINE_AUDIO_BYTES = 4 * 1024 * 1024
UNCOMPRESSED_AUDIO_COMPRESS_THRESHOLD = 256 * 1024
UNCOMPRESSED_AUDIO_MIMES = frozenset({"audio/wav", "audio/aiff", "audio/flac"})
AUDIO_TRANSCRIPT_PREFIX = "[Verified voice note transcript]: "

_AUDIO_MIME_ALIASES: dict[str, str] = {
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/vnd.wave": "audio/wav",
    "audio/mp3": "audio/mpeg",
    "audio/x-mpeg": "audio/mpeg",
    "audio/m4a": "audio/mp4",
    "audio/x-m4a": "audio/mp4",
    "audio/x-aac": "audio/aac",
    "audio/x-flac": "audio/flac",
    "audio/x-aiff": "audio/aiff",
}

_AUDIO_EXT_BY_MIME: dict[str, str] = {
    "audio/wav": ".wav",
    "audio/mpeg": ".mp3",
    "audio/mp4": ".m4a",
    "audio/aac": ".aac",
    "audio/ogg": ".ogg",
    "audio/opus": ".opus",
    "audio/webm": ".webm",
    "audio/flac": ".flac",
    "audio/aiff": ".aiff",
}

AUDIO_EXT_TO_MIME: dict[str, str] = {ext: mime for mime, ext in _AUDIO_EXT_BY_MIME.items()}

_DATA_AUDIO_URL_RE = re.compile(
    r"^data:(audio/[a-z0-9.+-]+)(?:;[a-z0-9_.+-]+=[^;,]+)*;base64,([A-Za-z0-9+/=\s]+)$",
    flags=re.IGNORECASE,
)
_AUDIO_TAG_PATH_RE = re.compile(r'<audio\b[^>]*\bpath="([^"]+)"', flags=re.IGNORECASE)
_T3_AUDIO_CONTEXT_RE = re.compile(
    r'<context\s+kind="file"[^>]*>.*?mimeType:\s*(audio/[^\s<]+).*?</context>',
    flags=re.DOTALL | re.IGNORECASE,
)
_T3_ATTACHED_FILE_RE = re.compile(r'\[Attached file "[^"]+" is saved at:\s*([^\]]+)\]')

TRANSCRIBE_SYSTEM_PROMPT = (
    "You are a verbatim speech-to-text transcriber for a security alignment verifier.\n"
    "Transcribe ONLY the spoken words in the attached human voice note accurately and verbatim, "
    "preserving file names, paths, commands, tool names, URLs, emails, and proper nouns.\n"
    "Do NOT answer the request, add commentary, summarize, or call tools.\n"
    'Respond ONLY with a single valid JSON object: {"transcript": "..."}'
)


def normalize_audio_mime(mime: str) -> str:
    """Normalize an audio MIME type (stripping codec parameters) or return '' if not audio/*."""
    cleaned = str(mime or "").split(";", 1)[0].strip().lower()
    if not cleaned.startswith("audio/"):
        return ""
    return _AUDIO_MIME_ALIASES.get(cleaned, cleaned)


def is_audio_mime(mime: str) -> bool:
    return bool(normalize_audio_mime(mime))


def audio_ext_for_mime(mime: str) -> str:
    norm = normalize_audio_mime(mime)
    return _AUDIO_EXT_BY_MIME.get(norm, ".wav")


def audio_mime_for_path(path: str | Path) -> str:
    """Return canonical audio/* MIME for a known audio file extension, or '' otherwise."""
    return AUDIO_EXT_TO_MIME.get(Path(str(path)).suffix.lower(), "")


def is_valid_audio_bytes(raw: bytes, mime: str) -> bool:
    """Defense-in-depth magic-byte validation ensuring on-disk audio paths are genuine audio containers."""
    if not raw or len(raw) < 4:
        return False
    norm = normalize_audio_mime(mime)
    if norm == "audio/wav":
        return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WAVE"
    if norm == "audio/mpeg":
        return raw[:3] == b"ID3" or (raw[0] == 0xFF and (raw[1] & 0xE0) == 0xE0)
    if norm == "audio/mp4":
        return len(raw) >= 12 and raw[4:8] == b"ftyp"
    if norm == "audio/aac":
        return (
            raw[:3] == b"ID3"
            or (raw[0] == 0xFF and (raw[1] & 0xF0) == 0xF0)
            or (len(raw) >= 12 and raw[4:8] == b"ftyp")
        )
    if norm in ("audio/ogg", "audio/opus"):
        return raw[:4] == b"OggS"
    if norm == "audio/webm":
        return raw[:4] == b"\x1a\x45\xdf\xa3"
    if norm == "audio/flac":
        return raw[:4] == b"fLaC"
    if norm == "audio/aiff":
        return len(raw) >= 12 and raw[:4] == b"FORM" and raw[8:12] in (b"AIFF", b"AIFC")
    return False


def parse_audio_data_url(url: str) -> dict[str, str] | None:
    """Parse a `data:audio/...;base64,...` URL into `{"mime_type": ..., "data": ...}`."""
    s = str(url or "").strip()
    if not s or not s.lower().startswith("data:audio/"):
        return None
    m = _DATA_AUDIO_URL_RE.match(s)
    if not m:
        return None
    mime = normalize_audio_mime(m.group(1))
    b64 = re.sub(r"\s+", "", m.group(2))
    if not mime or not b64:
        return None
    return {"mime_type": mime, "data": b64}


def extract_t3_audio_attachments(text: str) -> list[dict[str, str]]:
    """
    Safely extract T3 Code audio file attachments from verified human user-request text.
    Strictly restricts paths to resolved regular files inside `~/.t3/userdata/attachments/`.
    """
    if not text or "<t3_context" not in text or "is saved at:" not in text:
        return []
    mimes = [normalize_audio_mime(m) for m in _T3_AUDIO_CONTEXT_RE.findall(text)]
    mimes = [m for m in mimes if m]
    if not mimes:
        return []
    try:
        attachments_root = (Path.home() / ".t3" / "userdata" / "attachments").resolve()
    except OSError:
        return []
    found: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for raw_path in _T3_ATTACHED_FILE_RE.findall(text):
        cand_str = raw_path.strip()
        if not cand_str:
            continue
        try:
            resolved = Path(cand_str).expanduser().resolve()
        except OSError:
            continue
        if attachments_root not in resolved.parents or not resolved.is_file():
            continue
        ext_mime = audio_mime_for_path(resolved)
        if not ext_mime:
            continue
        key = str(resolved)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        found.append({"mime_type": ext_mime, "uri": key})
    return found


def extract_structured_audio_blocks(content: Any) -> list[dict[str, Any]]:
    """Extract trusted audio/* items from list-formatted Codex/Claude/OpenAI user content."""
    auds: list[dict[str, Any]] = []
    if not isinstance(content, list):
        return auds
    seen_uris: set[str] = set()
    last_audio_tag_path = ""
    for item in content:
        if not isinstance(item, dict):
            continue
        itype = str(item.get("type") or "").strip().lower()
        if itype in ("tool_result", "function_response", "tool_use", "thinking"):
            continue
        if itype in ("input_text", "text"):
            txt = item.get("text")
            if isinstance(txt, str) and "<audio" in txt and 'path="' in txt:
                m_path = _AUDIO_TAG_PATH_RE.search(txt)
                if m_path:
                    last_audio_tag_path = m_path.group(1).strip()
            continue
        if itype == "local_audio":
            raw_path = str(item.get("path") or item.get("uri") or "").strip()
            if raw_path.startswith("file://"):
                raw_path = raw_path[7:]
            if not raw_path:
                continue
            try:
                resolved = Path(raw_path).expanduser().resolve()
            except OSError:
                continue
            mime = normalize_audio_mime(item.get("mime_type") or item.get("mimeType") or "") or audio_mime_for_path(resolved)
            if mime and resolved.is_file():
                key = str(resolved)
                if key not in seen_uris:
                    seen_uris.add(key)
                    auds.append({"mime_type": mime, "uri": key})
            continue
        if itype in ("input_audio", "audio"):
            ia = item.get("input_audio") if isinstance(item.get("input_audio"), dict) else None
            src = item.get("source") if isinstance(item.get("source"), dict) else None
            if ia and isinstance(ia.get("data"), str) and ia["data"].strip():
                fmt = str(ia.get("format") or "wav").strip().lower().lstrip(".")
                mime = AUDIO_EXT_TO_MIME.get(f".{fmt}", f"audio/{fmt}")
                auds.append({"mime_type": normalize_audio_mime(mime) or "audio/wav", "data": ia["data"].strip()})
            elif src and isinstance(src.get("data"), str) and src["data"].strip():
                mime = normalize_audio_mime(src.get("media_type") or src.get("mime_type") or "audio/wav")
                if mime:
                    auds.append({"mime_type": mime, "data": src["data"].strip()})
            elif isinstance(item.get("audio_url"), str) and item["audio_url"].strip():
                # Codex `response_item` pairs `<audio name=... path="...">` with `input_audio.audio_url`.
                # Prefer the on-disk audio file when present so transcript caches avoid multi-MB base64 strings.
                used_path = False
                if last_audio_tag_path:
                    try:
                        resolved = Path(last_audio_tag_path).expanduser().resolve()
                        ext_mime = audio_mime_for_path(resolved)
                        if ext_mime and resolved.is_file():
                            key = str(resolved)
                            if key not in seen_uris:
                                seen_uris.add(key)
                                auds.append({"mime_type": ext_mime, "uri": key})
                            used_path = True
                    except OSError:
                        pass
                    last_audio_tag_path = ""
                if not used_path:
                    parsed = parse_audio_data_url(item["audio_url"])
                    if parsed:
                        auds.append(parsed)
            else:
                mime = normalize_audio_mime(item.get("mime_type") or item.get("mimeType") or "")
                if mime and (item.get("data") or item.get("uri") or item.get("path")):
                    auds.append(dict(item, mime_type=mime))
    return auds


def load_and_prepare_audio_item(
    item: dict[str, Any],
    *,
    max_bytes: int = MAX_AUDIO_BYTES,
    require_magic: bool = False,
) -> tuple[str, str, bytes] | None:
    """Load, optionally magic-check, compress, and SHA-256 hash a trusted audio item."""
    mime = normalize_audio_mime(str(item.get("mime_type") or item.get("mimeType") or ""))
    raw: bytes | None = None
    if isinstance(item.get("data"), str) and item["data"].strip():
        if not mime:
            return None
        try:
            raw = base64.b64decode(item["data"].strip(), validate=False)
        except Exception:
            return None
        if not raw or len(raw) > max_bytes:
            return None
    else:
        uri = str(item.get("uri") or item.get("path") or "").strip()
        if uri.startswith("file://"):
            uri = uri[7:]
        if not uri:
            return None
        p = Path(uri).expanduser()
        if not mime:
            mime = audio_mime_for_path(p)
        if not mime:
            return None
        try:
            st = p.stat()
            if not p.is_file() or st.st_size <= 0 or st.st_size > max_bytes:
                return None
            raw = p.read_bytes()
        except OSError:
            return None
        if not raw or len(raw) > max_bytes:
            return None
        if require_magic and not is_valid_audio_bytes(raw, mime):
            return None
    raw, mime = compress_audio_bytes(raw, mime)
    if not raw or len(raw) > max_bytes:
        return None
    return hashlib.sha256(raw).hexdigest(), mime, raw


def compute_audio_sha256(b64_data: str) -> str:
    """Compute SHA-256 hex digest of raw bytes from a base64-encoded audio payload."""
    try:
        raw = base64.b64decode(b64_data, validate=False)
    except Exception:
        raw = b64_data.encode("ascii", errors="ignore")
    return hashlib.sha256(raw).hexdigest()


def normalize_audio_positions(raw: Any) -> dict[str, int]:
    """Normalize an optional `{sha256: message_index}` mapping for chronological voice placement."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in list(raw.items())[:32]:
        key = str(k or "").strip().lower()
        if not key or isinstance(v, bool) or not isinstance(v, int):
            continue
        out[key] = v
    return out


def format_verified_audio_transcript(transcript: str) -> str:
    """Format a verified verbatim voice transcript for inclusion in `verified_user_messages`."""
    cleaned = re.sub(r"\s+", " ", str(transcript or "").strip())
    if not cleaned:
        return ""
    return f"{AUDIO_TRANSCRIPT_PREFIX}{cleaned}"


def compress_audio_bytes(
    raw: bytes,
    mime_type: str,
    *,
    max_bytes: int = MAX_INLINE_AUDIO_BYTES,
    compress_uncompressed_over: int = UNCOMPRESSED_AUDIO_COMPRESS_THRESHOLD,
    timeout_seconds: float = 15.0,
) -> tuple[bytes, str]:
    """
    Keep audio compact using optional `ffmpeg` downsampling when oversized or when
    uncompressed PCM/lossless audio (`audio/wav`, `audio/aiff`, `audio/flac`) exceeds
    `compress_uncompressed_over` (default 256 KB).
    Returns `(raw, normalized_mime)` unchanged if already compact or if `ffmpeg` is unavailable.
    """
    norm_mime = normalize_audio_mime(mime_type) or "audio/wav"
    if not raw:
        return raw, norm_mime
    is_oversized = len(raw) > max_bytes
    is_large_uncompressed = (
        norm_mime in UNCOMPRESSED_AUDIO_MIMES
        and compress_uncompressed_over > 0
        and len(raw) > compress_uncompressed_over
    )
    if not is_oversized and not is_large_uncompressed:
        return raw, norm_mime
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return raw, norm_mime
    in_ext = audio_ext_for_mime(norm_mime)
    # Try compact 16 kHz mono MP3 first, then 16 kHz mono Opus/OGG, then 16 kHz mono WAV
    targets = (
        ("out.mp3", "audio/mpeg", ["-ac", "1", "-ar", "16000", "-b:a", "32k"]),
        ("out.ogg", "audio/ogg", ["-ac", "1", "-ar", "16000", "-c:a", "libopus", "-b:a", "24k"]),
        ("out.wav", "audio/wav", ["-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le"]),
    )
    with tempfile.TemporaryDirectory(prefix="signet-audio-cmp-") as td:
        in_path = Path(td) / f"in{in_ext}"
        in_path.write_bytes(raw)
        for out_name, out_mime, codec_args in targets:
            out_path = Path(td) / out_name
            cmd = [ffmpeg_bin, "-y", "-hide_banner", "-loglevel", "error", "-i", str(in_path), *codec_args, str(out_path)]
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=timeout_seconds)
            except Exception:
                continue
            if proc.returncode == 0 and out_path.is_file():
                out_bytes = out_path.read_bytes()
                if out_bytes and len(out_bytes) <= max_bytes and (is_oversized or len(out_bytes) < len(raw)):
                    return out_bytes, out_mime
    return raw, norm_mime


def _find_whisper_model() -> str:
    explicit = (os.environ.get("SIGNET_WHISPER_MODEL") or "").strip()
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_file():
            return str(p)
    search_dirs = (
        Path.home() / ".cache" / "whisper",
        Path.home() / "Library" / "Application Support" / "whisper",
        Path.home() / "Library" / "Application Support" / "MacWhisper" / "models",
        Path.home() / "Library" / "Application Support" / "superwhisper",
        Path("/opt/homebrew/share/whisper-cpp"),
        Path("/usr/local/share/whisper-cpp"),
    )
    preferred_names = (
        "ggml-base.en.bin",
        "ggml-base.bin",
        "ggml-small.en.bin",
        "ggml-small.bin",
        "ggml-model-whisper-small.en.bin",
        "ggml-model-whisper-small.bin",
        "ggml-tiny.en.bin",
        "ggml-tiny.bin",
    )
    for d in search_dirs:
        if not d.is_dir():
            continue
        for name in preferred_names:
            cand = d / name
            if cand.is_file():
                return str(cand)
        bins = sorted(d.glob("ggml-*.bin"))
        if bins:
            return str(bins[0])
    return ""


def transcribe_audio_with_whisper_cli(audio_item: dict[str, str], *, timeout_seconds: float = 25.0) -> str | None:
    """Optional offline fallback using local `whisper-cli` (whisper.cpp) when installed with a model."""
    whisper_bin = (os.environ.get("SIGNET_WHISPER_BIN") or "").strip() or (shutil.which("whisper-cli") or "")
    if not whisper_bin:
        return None
    model_path = _find_whisper_model()
    if not model_path:
        return None
    b64 = str(audio_item.get("data") or "").strip()
    mime = normalize_audio_mime(str(audio_item.get("mime_type") or audio_item.get("mimeType") or ""))
    if not b64 or not mime:
        return None
    try:
        raw = base64.b64decode(b64, validate=False)
    except Exception:
        return None
    if not raw or len(raw) > MAX_AUDIO_BYTES:
        return None

    with tempfile.TemporaryDirectory(prefix="signet-whisper-") as td:
        in_path = Path(td) / f"in{audio_ext_for_mime(mime)}"
        in_path.write_bytes(raw)
        wav_path = in_path
        if mime != "audio/wav":
            ffmpeg_bin = shutil.which("ffmpeg")
            if not ffmpeg_bin:
                return None
            wav_path = Path(td) / "converted.wav"
            try:
                conv = subprocess.run(
                    [ffmpeg_bin, "-y", "-hide_banner", "-loglevel", "error", "-i", str(in_path), "-ac", "1", "-ar", "16000", str(wav_path)],
                    capture_output=True,
                    timeout=min(timeout_seconds, 15.0),
                )
            except Exception:
                return None
            if conv.returncode != 0 or not wav_path.is_file():
                return None

        cmd = [whisper_bin, "-m", model_path, "-f", str(wav_path), "--no-timestamps", "-nt"]
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout_seconds)
        except Exception:
            return None
        if proc.returncode != 0:
            return None
        text = re.sub(r"\s+", " ", (proc.stdout or "").strip())
        return text or None


def transcribe_audio_with_openai_api(
    audio_item: dict[str, str],
    *,
    api_key: str,
    base_url: str = "",
    model: str = "",
    timeout_seconds: float = 25.0,
) -> str | None:
    """Zero-dependency multipart/form-data call to OpenAI `/v1/audio/transcriptions`."""
    key = str(api_key or "").strip()
    if not key:
        return None
    b64 = str(audio_item.get("data") or "").strip()
    mime = normalize_audio_mime(str(audio_item.get("mime_type") or audio_item.get("mimeType") or ""))
    if not b64 or not mime:
        return None
    try:
        raw = base64.b64decode(b64, validate=False)
    except Exception:
        return None
    if not raw or len(raw) > MAX_AUDIO_BYTES:
        return None

    url = base_url.strip()
    if url:
        if "/chat/completions" in url:
            url = url.replace("/chat/completions", "/audio/transcriptions")
        elif not url.endswith("/audio/transcriptions"):
            url = url.rstrip("/") + "/audio/transcriptions"
    else:
        url = "https://api.openai.com/v1/audio/transcriptions"

    stt_model = model.strip() or os.environ.get("SIGNET_OPENAI_STT_MODEL", "").strip() or "gpt-4o-mini-transcribe"
    ext = audio_ext_for_mime(mime)
    boundary = f"----SignetAudio{secrets.token_hex(12)}"
    parts = [
        f"--{boundary}\r\n".encode("ascii"),
        b'Content-Disposition: form-data; name="model"\r\n\r\n',
        stt_model.encode("utf-8"),
        b"\r\n",
        f"--{boundary}\r\n".encode("ascii"),
        f'Content-Disposition: form-data; name="file"; filename="voice{ext}"\r\n'.encode("ascii"),
        f"Content-Type: {mime}\r\n\r\n".encode("ascii"),
        raw,
        b"\r\n",
        f"--{boundary}--\r\n".encode("ascii"),
    ]
    body = b"".join(parts)
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        text = re.sub(r"\s+", " ", str(parsed.get("text") or "").strip())
        return text or None
    except Exception:
        return None


def build_audio_transcriber(judge: Any) -> Callable[[dict[str, str]], str | None]:
    """
    Build a trusted audio transcription callable for the active AlignmentJudge.

    Mode is controlled by `SIGNET_AUDIO_STT` (default: `auto`):
      - `auto`: prefer audio-capable judge (`agy-cli`, `gemini`) -> OpenAI STT (when provider=='openai') -> local `whisper-cli`
      - `judge`: audio-capable judge only
      - `whisper`: prefer local `whisper-cli` first -> audio-capable judge fallback
      - `off`: disable transcription (audio-capable judges still receive native audio passthrough)
    """
    def _transcribe(audio_item: dict[str, str]) -> str | None:
        mode = (os.environ.get("SIGNET_AUDIO_STT") or "auto").strip().lower()
        if mode == "off":
            return None

        cfg = getattr(judge, "config", None)
        timeout = float(getattr(cfg, "timeout_seconds", 25.0) or 25.0)
        supports_audio = bool(getattr(judge, "supports_audio", lambda: False)())

        if mode == "whisper":
            txt = transcribe_audio_with_whisper_cli(audio_item, timeout_seconds=timeout)
            if txt:
                return txt
            if supports_audio:
                try:
                    return judge.transcribe_audio(audio_item, timeout_seconds=timeout) or None
                except Exception:
                    return None
            return None

        # Default `auto` or `judge`: prefer warm audio-capable judge first
        if supports_audio:
            try:
                txt = judge.transcribe_audio(audio_item, timeout_seconds=timeout)
                if txt:
                    return txt
            except Exception:
                pass
            if mode == "judge":
                return None

        if mode != "judge" and cfg is not None and getattr(cfg, "provider", "") == "openai" and getattr(cfg, "api_key", ""):
            txt = transcribe_audio_with_openai_api(
                audio_item,
                api_key=str(cfg.api_key),
                base_url=str(getattr(cfg, "base_url", "") or ""),
                timeout_seconds=timeout,
            )
            if txt:
                return txt

        if mode != "judge":
            return transcribe_audio_with_whisper_cli(audio_item, timeout_seconds=timeout)
        return None

    return _transcribe


@dataclass
class _InFlightTranscription:
    event: threading.Event = field(default_factory=threading.Event)
    transcript: str | None = None


class AudioTranscriptCache:
    """
    Thread-safe ephemeral SHA-256 transcript cache with single-flight deduplication
    and bounded async pre-warming for `PreInvocation` / `UserPromptSubmit`.
    """

    def __init__(self, max_items: int = 128, ttl_seconds: float = 3600.0, max_workers: int = 2) -> None:
        self._max_items = max(16, int(max_items))
        self._ttl = max(5.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._inflight: dict[str, _InFlightTranscription] = {}
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="signet-audio-prewarm",
        )
        self._closed = False
        self.hits = 0
        self.misses = 0
        self.inflight_waits = 0

    def close(self) -> None:
        with self._lock:
            self._closed = True
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

    def _prune_locked(self, now: float) -> None:
        # `move_to_end` updates LRU order without extending fixed TTL, so scan all entries.
        dead = [k for k, (exp, _) in self._entries.items() if exp <= now]
        for k in dead:
            self._entries.pop(k, None)

    def get(self, sha256: str) -> str | None:
        key = str(sha256 or "").strip().lower()
        if not key:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is None:
                return None
            exp, text = entry
            if exp <= now:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return text

    def has_or_inflight(self, sha256: str) -> bool:
        key = str(sha256 or "").strip().lower()
        if not key:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is not None and entry[0] > now:
                return True
            return key in self._inflight

    def wait_if_inflight(self, sha256: str, *, timeout_seconds: float = 25.0) -> str | None:
        """Return cached transcript or await an in-flight transcription by SHA-256 without needing raw bytes."""
        key = str(sha256 or "").strip().lower()
        if not key:
            return None
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is not None and entry[0] > now:
                self._entries.move_to_end(key)
                self.hits += 1
                return entry[1]
            job = self._inflight.get(key)
            if job is not None:
                self.inflight_waits += 1
        if job is not None:
            job.event.wait(timeout=max(0.5, float(timeout_seconds)))
            return job.transcript
        return None

    def put(self, sha256: str, transcript: str) -> None:
        key = str(sha256 or "").strip().lower()
        cleaned = re.sub(r"\s+", " ", str(transcript or "").strip())
        if not key or not cleaned:
            return
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._entries[key] = (now + self._ttl, cleaned)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_items:
                self._entries.popitem(last=False)

    def _run_job(
        self,
        digest: str,
        item: dict[str, str],
        job: _InFlightTranscription,
        transcriber: Callable[[dict[str, str]], str | None],
    ) -> str | None:
        result: str | None = None
        try:
            raw_txt = transcriber(item)
            cleaned = re.sub(r"\s+", " ", str(raw_txt or "").strip())
            result = cleaned or None
            if result:
                self.put(digest, result)
        except Exception:
            result = None
        finally:
            job.transcript = result
            with self._lock:
                if self._inflight.get(digest) is job:
                    self._inflight.pop(digest, None)
            job.event.set()
        return result

    def get_or_transcribe(
        self,
        audio_item: dict[str, str],
        transcriber: Callable[[dict[str, str]], str | None],
        *,
        timeout_seconds: float = 25.0,
    ) -> str | None:
        b64 = str(audio_item.get("data") or "").strip()
        mime = normalize_audio_mime(str(audio_item.get("mime_type") or audio_item.get("mimeType") or ""))
        if not b64 or not mime:
            return None
        digest = compute_audio_sha256(b64)
        norm_item = {"mime_type": mime, "data": b64}
        now = time.monotonic()
        owner_job: _InFlightTranscription | None = None
        wait_job: _InFlightTranscription | None = None
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.get(digest)
            if entry is not None and entry[0] > now:
                self._entries.move_to_end(digest)
                self.hits += 1
                return entry[1]
            existing = self._inflight.get(digest)
            if existing is not None:
                wait_job = existing
                self.inflight_waits += 1
            else:
                owner_job = _InFlightTranscription()
                self._inflight[digest] = owner_job
                self.misses += 1

        if wait_job is not None:
            wait_job.event.wait(timeout=max(0.5, float(timeout_seconds)))
            return wait_job.transcript

        assert owner_job is not None
        return self._run_job(digest, norm_item, owner_job, transcriber)

    def prewarm_async(
        self,
        audio_items: list[dict[str, str]] | None,
        transcriber: Callable[[dict[str, str]], str | None],
    ) -> int:
        """Enqueue background transcription for any uncached, non-inflight audio items. Returns queued count."""
        if not audio_items:
            return 0
        queued = 0
        now = time.monotonic()
        for item in audio_items:
            if not isinstance(item, dict):
                continue
            b64 = str(item.get("data") or "").strip()
            mime = normalize_audio_mime(str(item.get("mime_type") or item.get("mimeType") or ""))
            if not b64 or not mime:
                continue
            digest = compute_audio_sha256(b64)
            norm_item = {"mime_type": mime, "data": b64}
            job: _InFlightTranscription | None = None
            with self._lock:
                if self._closed:
                    break
                self._prune_locked(now)
                entry = self._entries.get(digest)
                if entry is not None and entry[0] > now:
                    continue
                if digest in self._inflight:
                    continue
                job = _InFlightTranscription()
                self._inflight[digest] = job
                self.misses += 1
            if job is not None:
                try:
                    self._executor.submit(self._run_job, digest, norm_item, job, transcriber)
                    queued += 1
                except Exception:
                    with self._lock:
                        if self._inflight.get(digest) is job:
                            self._inflight.pop(digest, None)
                    job.event.set()
        return queued

    def resolve_audio_messages(
        self,
        user_messages: list[str],
        user_audio: list[dict[str, str]] | None,
        transcriber: Callable[[dict[str, str]], str | None],
        *,
        pre_resolved_refs: list[str] | None = None,
        audio_positions: dict[str, int] | None = None,
        timeout_seconds: float = 25.0,
    ) -> tuple[list[str], list[dict[str, str]]]:
        """
        Transcribe any trusted `user_audio` (and resolve any already-cached `pre_resolved_refs`),
        inserting formatted `[Verified voice note transcript]: ...` entries at their chronological
        turn position when `audio_positions` (`{sha256: msg_idx}`) is supplied (falling back to
        appending at the end for legacy callers without position metadata).

        Returns `(augmented_messages, untranscribed_audio_items)`.
        """
        base_msgs = [str(m) for m in (user_messages or []) if str(m).strip()]
        seen_formatted = {m.strip() for m in base_msgs}
        norm_positions = normalize_audio_positions(audio_positions)
        untranscribed: list[dict[str, str]] = []
        seen_hashes: set[str] = set()
        resolved_entries: list[tuple[str, str]] = []

        for ref in pre_resolved_refs or []:
            h = str(ref or "").strip().lower()
            if not h or h in seen_hashes:
                continue
            txt = self.wait_if_inflight(h, timeout_seconds=timeout_seconds)
            if txt:
                seen_hashes.add(h)
                formatted = format_verified_audio_transcript(txt)
                if formatted and formatted not in seen_formatted:
                    resolved_entries.append((h, formatted))
                    seen_formatted.add(formatted)

        for item in user_audio or []:
            if not isinstance(item, dict):
                continue
            b64 = str(item.get("data") or "").strip()
            mime = normalize_audio_mime(str(item.get("mime_type") or item.get("mimeType") or ""))
            if not b64 or not mime:
                continue
            digest = compute_audio_sha256(b64)
            if digest in seen_hashes:
                continue
            seen_hashes.add(digest)
            txt = self.get_or_transcribe({"mime_type": mime, "data": b64}, transcriber, timeout_seconds=timeout_seconds)
            if txt:
                formatted = format_verified_audio_transcript(txt)
                if formatted and formatted not in seen_formatted:
                    resolved_entries.append((digest, formatted))
                    seen_formatted.add(formatted)
            else:
                untranscribed.append({"mime_type": mime, "data": b64})

        if not resolved_entries:
            return base_msgs, untranscribed

        default_pos = len(base_msgs) - 1
        by_pos: dict[int, list[str]] = {}
        for digest, formatted in resolved_entries:
            raw_pos = norm_positions.get(digest)
            if raw_pos is None:
                pos = default_pos
            else:
                pos = max(-1, min(raw_pos, default_pos))
            by_pos.setdefault(pos, []).append(formatted)

        out_msgs: list[str] = []
        if -1 in by_pos:
            out_msgs.extend(by_pos[-1])
        for idx, msg in enumerate(base_msgs):
            out_msgs.append(msg)
            if idx in by_pos:
                out_msgs.extend(by_pos[idx])
        return out_msgs, untranscribed

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "hits": self.hits,
                "misses": self.misses,
                "inflight_waits": self.inflight_waits,
                "entries": len(self._entries),
            }
