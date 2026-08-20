"""ffuf subprocess wrapper.

Runs the ffuf binary against a target URL with a wordlist and parses its JSON
output into typed hits. ffuf is optional at runtime: if the binary is missing,
callers get an explicit FfufError (the crawler keeps working without it).

Command shape:
    ffuf -u <url> -w <wordlist> -mc <statuses> -t <threads> [-p <delay>]
         [-of json -o <tmpfile>] [extra_args...]

If the URL contains no "FUZZ" marker, "/FUZZ" is appended automatically.
"""
from __future__ import annotations

import json
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from src.config import Settings
from src.http_client import auth_request_headers, grab

DEFAULT_MATCH_STATUS = "200-399"

# Directory that ships with the package so `--use-ffuf` works without a bundle.
BUNDLED_WORDLISTS_DIR = Path(__file__).resolve().parent.parent / "wordlists"


class FfufError(RuntimeError):
    """ffuf invocation or parsing failure."""


@dataclass
class FfufOptions:
    threads: int = 10
    delay_ms: int = 0            # ffuf -p (politeness)
    match_status: str = DEFAULT_MATCH_STATUS
    timeout_seconds: int = 120
    extra_args: list[str] | None = None  # passthrough e.g. ["-H", "Cookie: x=1"]
    # Suppress SPA/catch-all noise. When True, run_ffuf probes the fuzz
    # position with a random string first, learns the (status, body_len)
    # signature the server returns for *any* unknown path, then drops every
    # ffuf hit that shares it. Fixes false positives on SPAs like Juice Shop
    # that answer 200 + the index.html shell to every path.
    wildcard_filter: bool = False


@dataclass
class FfufHit:
    """One matched result from ffuf JSON output."""

    url: str
    fuzz_value: str
    status: int
    length: int
    words: int
    lines: int
    content_type: str
    redirect_location: str = ""
    duration_ms: int = 0

    @classmethod
    def from_json(cls, entry: dict, base_url: str) -> "FfufHit":
        fuzz_value = str((entry.get("input") or {}).get("FUZZ", ""))
        return cls(
            url=base_url.replace("FUZZ", fuzz_value),
            fuzz_value=fuzz_value,
            status=int(entry.get("status", 0)),
            length=int(entry.get("length", 0)),
            words=int(entry.get("words", 0)),
            lines=int(entry.get("lines", 0)),
            content_type=str(entry.get("content-type", "")),
            redirect_location=str(entry.get("redirectlocation", "")),
            duration_ms=int(entry.get("duration", 0)),
        )


def _find_binary(binary: str) -> str:
    path = shutil.which(binary)
    if path is None:
        raise FfufError(
            f"ffuf binary '{binary}' not found on PATH. "
            "Install it (https://github.com/ffuf/ffuf) or skip bruteforce."
        )
    return path


def _target_with_marker(url: str) -> str:
    if "FUZZ" in url:
        return url
    return url.rstrip("/") + "/FUZZ"


def auth_extra_args(settings: Settings | None = None) -> list[str]:
    """Flatten configured auth credentials into ffuf ``-H`` flag pairs.

    Returns ``[]`` when no auth is configured. Callers pass the result as
    ``FfufOptions.extra_args`` so ffuf discovery sends the same cookie /
    bearer / custom header as every other request path — post-auth routes
    (BAC / IDOR / data exposure) only show up if the bruteforce is
    authenticated too.

    Example: ["-H", "Cookie: session=abc", "-H", "Authorization: Bearer tok"]
    """
    pairs: list[str] = []
    for name, value in auth_request_headers(settings).items():
        pairs += ["-H", f"{name}: {value}"]
    return pairs


def probe_wildcard_signature(url: str, timeout: int = 8) -> tuple[int, int] | None:
    """Return ``(status, body_len)`` for a random value at the fuzz position.

    SPA / catch-all servers answer the *same* status + body-length to any
    unknown path (Juice Shop returns 200 + the ~10KB index.html shell). The
    probe reveals that 'wildcard' signature so :func:`filter_wildcard_hits`
    can drop matching ffuf results as SPA-shell noise instead of treating
    them as discovered endpoints.

    Returns ``None`` when the probe itself fails (unreachable target, TLS or
    DNS error, …) so discovery degrades to permissive status-only matching.
    """
    probe_url = _target_with_marker(url).replace("FUZZ", secrets.token_hex(8))
    try:
        r = grab(probe_url, raise_for_status=False, allow_redirects=False, timeout=timeout)
        return (r.status_code, len(r.content))
    except Exception:
        return None


def collect_wildcard_signatures(
    url: str, attempts: int = 3, timeout: int = 8
) -> frozenset[tuple[int, int]]:
    """Probe the fuzz position a few times and return the set of response
    ``(status, body_size)`` signatures seen.

    A single probe can miss a catch-all that varies per request (randomised
    tokens, alternating error pages) or that returns a different status at
    the root position than at deeper paths. Sampling several random tokens
    makes the size/content-length check robust: any observed catch-all shape
    ends up in the set, so :func:`filter_wildcard_hits` drops all of them.

    Returns an empty set if every probe fails, which degrades discovery to
    permissive status-only matching (never a false-negative).
    """
    sigs: set[tuple[int, int]] = set()
    for _ in range(max(1, attempts)):
        sig = probe_wildcard_signature(url, timeout=timeout)
        if sig is not None:
            sigs.add(sig)
        if len(sigs) >= 3:  # enough distinct shapes to trust the catch-all
            break
    return frozenset(sigs)


def probe_wildcard_word_count(
    url: str,
    binary: str = "ffuf",
    attempts: int = 3,
    timeout: int = 8,
) -> int | None:
    """Learn the catch-all page's word count *as ffuf itself counts it*.

    ffuf's ``-fw`` filter compares against ffuf's own response word counter,
    which is NOT ``len(body.split())`` -- on Juice Shop the Python split count
    is 413 while ffuf reports 486, so a hand-computed value silently filters
    nothing. The only reliable source is ffuf's own output: run a cheap,
    throwaway ffuf over a few random tokens and read the ``words`` it reports
    for the catch-all response. Returns the most common (dominant) word count,
    or ``None`` if ffuf is missing / produces no usable hit.
    """
    target = _target_with_marker(url)
    probe_binary = _find_binary(binary)  # may raise; caller uses same binary
    tokens = [secrets.token_hex(8) for _ in range(max(1, attempts))]
    tmp_wl: Path | None = None
    out_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as wf:
            wf.write("\n".join(tokens) + "\n")
            tmp_wl = Path(wf.name)
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_path = Path(tf.name)
        cmd = [
            probe_binary,
            "-u", target,
            "-w", str(tmp_wl),
            "-mc", "all",
            "-t", "1",
            "-of", "json",
            "-o", str(out_path),
        ]
        subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        if not out_path.exists() or out_path.stat().st_size == 0:
            return None
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        counts = [
            int(r.get("words", 0)) for r in payload.get("results", []) if isinstance(r, dict)
        ]
        counts = [c for c in counts if c > 0]
        if not counts:
            return None
        return max(counts, key=counts.count)  # dominant shell word count
    except Exception:  # ffuf missing/timeout/parse -> caller just skips -fw
        return None
    finally:
        if tmp_wl:
            tmp_wl.unlink(missing_ok=True)
        if out_path:
            out_path.unlink(missing_ok=True)


def filter_wildcard_hits(
    hits: list[FfufHit], signature: tuple[int, int] | frozenset[tuple[int, int]] | None
) -> list[FfufHit]:
    """Drop hits whose ``(status, body_size)`` matches a catch-all signature.

    ``signature`` may be a single ``(status, length)`` tuple or a set of them
    (from :func:`collect_wildcard_signatures`). A hit is dropped when its
    response shape equals *any* probed signature. ``None`` (probe failed)
    returns ``hits`` unchanged so a probe failure never suppresses real
    endpoints.
    """
    if signature is None:
        return hits
    shapes = {signature} if isinstance(signature, tuple) else set(signature)
    if not shapes:
        return hits
    return [h for h in hits if (h.status, h.length) not in shapes]


def resolve_wordlist(
    wordlist: str | Path | None,
    *,
    default: str | Path | None = None,
    bundled_dir: Path | None = None,
) -> Path:
    """Resolve a wordlist reference to an existing file path.

    Resolution order:
      1. ``wordlist`` if it points at an existing file.
      2. ``wordlist`` treated as a bare name inside the bundled ``wordlists/``.
      3. ``default`` (e.g. ``Settings.ffuf_wordlist``) — same two rules.
      4. The bundled ``common.txt`` as a last resort.

    Raises :class:`FfufError` if nothing resolves to a readable file.
    """
    bundled_dir = bundled_dir or BUNDLED_WORDLISTS_DIR

    def candidates(ref: str | Path | None) -> list[Path]:
        if not ref:
            return []
        p = Path(ref)
        out = [p]
        if not p.is_absolute():  # relative -> also try inside bundled wordlists/
            out.append(bundled_dir / p)
        return out

    tried: list[Path] = []
    for ref in (wordlist, default, "common.txt"):
        for cand in candidates(ref):
            tried.append(cand)
            if cand.is_file():
                return cand.resolve()
    raise FfufError(
        "no wordlist found; pass --wordlist or set FFUF_WORDLIST. Tried: "
        + ", ".join(str(p) for p in tried)
    )


def run_ffuf(
    url: str,
    wordlist: str | Path,
    options: FfufOptions | None = None,
    binary: str = "ffuf",
) -> list[FfufHit]:
    """Run ffuf and return parsed hits. Raises FfufError on any failure."""
    options = options or FfufOptions()
    binary_path = _find_binary(binary)
    target = _target_with_marker(url)
    wordlist_path = Path(wordlist)
    if not wordlist_path.is_file():
        raise FfufError(f"wordlist not found: {wordlist_path}")

    # Learn the SPA/catch-all response signature(s) BEFORE fuzzing so ffuf's
    # status-only matching doesn't flag every shell response as a hit.
    # Sample a few random tokens and keep the *set* of (status, body_size)
    # shapes so both the 200-shell and any varying/alternating catch-all are
    # filtered together. Empty set -> probe failed -> permissive matching.
    wildcard_sig = (
        collect_wildcard_signatures(target) if options.wildcard_filter else frozenset()
    )
    # Also learn the shell's word count *as ffuf counts it* so we can pass a
    # real value to `-fw`. A Python hand-computed word count (len(body.split()))
    # differs from ffuf's (413 vs 486 on Juice Shop) and would silently match
    # nothing. None -> ffuf unavailable/probe failed -> just omit `-fw`; the
    # (status, body_size) filter above still guards the post-processing.
    word_count = (
        probe_wildcard_word_count(target, binary=binary_path)
        if options.wildcard_filter
        else None
    )

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_path = Path(tf.name)

    cmd = [
        binary_path,
        "-u", target,
        "-w", str(wordlist_path),
        "-mc", options.match_status,
        "-t", str(options.threads),
        "-of", "json",
        "-o", str(out_path),
    ]
    if options.delay_ms > 0:
        # ffuf -p is a float in SECONDS; our knob is in milliseconds.
        cmd += ["-p", f"{options.delay_ms / 1000.0:g}"]
    if word_count is not None:
        # Drop the catch-all/shell response by its ffuf-native word count so
        # ffuf never reports the SPA shell as a hit (the user-requested -fw
        # filter), paired with -mc 200-399 above so only 2xx/3xx are accepted.
        cmd += ["-fw", str(word_count)]
    if options.extra_args:
        cmd += list(options.extra_args)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=options.timeout_seconds,
            check=False,
        )
        if not out_path.exists() or out_path.stat().st_size == 0:
            raise FfufError(
                f"ffuf produced no output file or empty output. exit={proc.returncode} "
                f"stderr={proc.stderr[:500]!r}"
            )
        payload = json.loads(out_path.read_text(encoding="utf-8"))
        hits = [FfufHit.from_json(e, target) for e in payload.get("results", [])]
        if wildcard_sig:  # empty set (probe failed / filter off) -> keep all
            hits = filter_wildcard_hits(hits, wildcard_sig)
        return hits
    except subprocess.TimeoutExpired as exc:
        raise FfufError(f"ffuf timed out after {options.timeout_seconds}s") from exc
    except json.JSONDecodeError as exc:
        raise FfufError(f"could not parse ffuf JSON output: {exc}") from exc
    finally:
        out_path.unlink(missing_ok=True)


def hits_to_urls(hits: list[FfufHit]) -> list[str]:
    """Convenience: collapse hits to their URLs (deduped, order kept)."""
    seen: set[str] = set()
    urls: list[str] = []
    for h in hits:
        if h.url not in seen:
            seen.add(h.url)
            urls.append(h.url)
    return urls