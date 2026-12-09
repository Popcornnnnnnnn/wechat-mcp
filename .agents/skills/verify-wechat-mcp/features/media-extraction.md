# Media extraction

Media extraction resolves local WeChat attachments through `hardlink.db` and `VoiceInfo`, decodes V2 `.dat` encrypted images offline (with optional Apple Vision OCR and native MCP `ImageContent`), converts SILK v3 / `OPUS_RAW_V1` voice notes to 16 kHz PCM WAV, and exports local documents (`0600`) with bounded `.txt`/`.docx`/`.xlsx`/`.pptx`/`.pdf` text extraction.

## Sub-features

- `media-image-v2` detects `encrypted_container == "dat_v2"` via `wechat_core_media_status`, derives V2 AES/XOR keys offline from `kvcomm`, writes a `0600` PNG (`89504e470d0a1a0a`), runs Apple Vision OCR (`ocr=True`), and returns native MCP `ImageContent` (`return_image=True`).
- `media-audio-silk` decodes local SILK v3 `VoiceInfo` blobs via `wechat_core_audio_derive` into a `0600` RIFF/WAVE 16 kHz PCM WAV file.
- `media-doc-extract` exports local `.txt` and `.docx` file attachments via `wechat_core_media_export(..., extract_text=True)` at `0600` permissions and extracts bounded text without external binaries.

## How to get to it (user POV)

- Call `wechat_core_media_status(group=<session>, source_server_id=<id>)` to discover local `resource_id` values and container encryption type.
- Call `wechat_core_image_derive(resource_id=..., session=..., source_server_id=..., ocr=True, return_image=True)` to decode a cached image and inspect it directly as MCP `ImageContent`.
- Call `wechat_core_audio_derive(resource_id=..., session=..., source_server_id=..., transcribe=False)` to derive a 16 kHz PCM WAV file.
- Call `wechat_core_media_export(resource_id=..., session=..., source_server_id=..., extract_text=True)` to export an attachment and extract document text.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"` (seeds V2 `.dat` PNG `server_id=5001`, SILK v3 voice `server_id=5002`, `.txt` file `server_id=5005`, and `.docx` file `server_id=5006`).
- `.venv` has `pilk` installed (`doctor` reports `pilk=ready`, `OCR=apple_vision`).

- **End-to-end MCP media extraction suite.** Open a real FastMCP stdio session and drive `wechat_core_media_status`, `wechat_core_image_derive(ocr=True, return_image=True)`, `wechat_core_audio_derive`, and `wechat_core_media_export(extract_text=True)` for both `.txt` and `.docx`, verifying output magic bytes (`PNG`, `RIFF`/`WAVE`), `16000` Hz sample rate, Apple Vision OCR on macOS, and `0600` permissions on disk. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature media-extraction`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/media-extraction.json` report `"passed": true`, `image.container == "dat_v2"`, `image.png_magic_ok == true`, `image.ocr_backend == "apple_vision"`, `image.inline_image_type == "image"`, `image.inline_head_hex == "89504e470d0a1a0a"`, `image.mode == "0o600"`, `audio.wav_magic_ok == true`, `audio.sample_rate == 16000`, `audio.mode == "0o600"`, `documents.txt_mode == "0o600"`, and `documents.docx_mode == "0o600"`.

## Gotchas

- `wechat_core_image_derive(..., return_image=True)` returns a two-element MCP content list (`[TextContent(json), ImageContent(base64)]`) rather than a single JSON object; clients must parse multipart content.
- `wechat_core_media_export(..., extract_text=True)` only extracts text when `media_type == "file"`; images, videos, and voices return `document_text.status == "unsupported"`.
- `wechat_core_audio_derive` requires `pilk` (`popcornnn-wechat-mcp[media]`) for SILK v3 streams and system `libopus` (`/opt/homebrew/lib/libopus.dylib`) for WeChat 4.x `OPUS_RAW_V1` streams. If `pilk` is missing, `demo.py` writes a stub SILK header and audio derivation fails — report the missing dependency instead of weakening the check.
- Whisper STT (`transcribe=True`) requires a configured `WECHAT_WHISPER_MODEL` or `WECHAT_TRANSCRIBE_CMD`; when unconfigured, `transcriber_available` is `false` cleanly.
- Never save decoded real-user images, audio, or document text inside the repository; keep all exports in private `0700` temp directories and scrub paths from reports.
