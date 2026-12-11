"""Gateway-owned, SSRF-resistant fetch adapter for configured MCP tools."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Callable

from interceptor.pinned_https import PinnedHTTPSContent


class SafeFetchError(ValueError):
    """A stable, non-secret reason suitable for audit and client responses."""
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class SafeFetchPlan:
    tool_name: str
    request: Any
    url_digest: str
    hostname: str


def _limit_pdf_worker(memory_bytes: int):
    """Return a POSIX child limiter; Windows still gets a hard timeout."""
    if os.name == "nt":
        return None
    def apply():
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        if hasattr(resource, "RLIMIT_NPROC"):
            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    return apply


def extract_pdf_isolated(raw: bytes, max_pages: int, max_chars: int) -> str:
    command = [sys.executable, "-m", "interceptor.pdf_worker", str(max_pages), str(max_chars)]
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PYTHONIOENCODING": "utf-8"},
            preexec_fn=_limit_pdf_worker(256 * 1024 * 1024),
        )
        stdout, _ = process.communicate(raw, timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise SafeFetchError("pdf_extraction_timeout")
    except OSError as exc:
        raise SafeFetchError("pdf_extractor_unavailable") from exc
    if process.returncode != 0 or len(stdout) > max_chars * 4 + 1024:
        raise SafeFetchError("pdf_document_rejected")
    try:
        payload = json.loads(stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SafeFetchError("pdf_document_rejected") from exc
    text = payload.get("text") if isinstance(payload, dict) else None
    if not isinstance(text, str) or len(text) > max_chars:
        raise SafeFetchError("pdf_document_rejected")
    return text


class SafeFetchService:
    """Owns network dispatch for selected URL-reading MCP tools.

    Tool-to-argument mappings are explicit. The service returns a normal MCP
    tool result with gateway-owned provenance; it never reveals a raw URL or IP.
    """
    def __init__(self, tool_url_paths: dict[str, str], allowed_hosts, *, timeout=10,
                 max_bytes=1024*1024, max_pdf_pages=32, max_text_chars=100_000,
                 transport=None, pdf_extractor: Callable[[bytes,int,int],str] | None=None):
        if not tool_url_paths or any(
            not isinstance(tool,str) or not tool or not isinstance(path,str) or not path
            for tool,path in tool_url_paths.items()
        ):
            raise ValueError("Safe fetch needs explicit tool URL mappings")
        if not 1 <= max_pdf_pages <= 256 or not 1 <= max_text_chars <= 1_000_000:
            raise ValueError("Invalid document extraction bounds")
        self.tool_url_paths=dict(tool_url_paths)
        self.transport=transport or PinnedHTTPSContent(
            allowed_hosts, timeout=timeout, max_bytes=max_bytes)
        self.max_pdf_pages=max_pdf_pages
        self.max_text_chars=max_text_chars
        self.pdf_extractor=pdf_extractor or extract_pdf_isolated

    def handles(self, tool_name: str) -> bool:
        return tool_name in self.tool_url_paths

    def prepare(self, tool_name: str, arguments: dict[str, Any]) -> SafeFetchPlan:
        if not self.handles(tool_name) or not isinstance(arguments,dict):
            raise SafeFetchError("safe_fetch_mapping_denied")
        value: Any = arguments
        for part in self.tool_url_paths[tool_name].split('.'):
            if not part or not isinstance(value,dict) or part not in value:
                raise SafeFetchError("safe_fetch_url_missing")
            value=value[part]
        if not isinstance(value,str):
            raise SafeFetchError("safe_fetch_url_missing")
        try:
            prepared=self.transport.prepare(value)
        except (ValueError,UnicodeError,OSError) as exc:
            raise SafeFetchError("safe_fetch_network_policy_denied") from exc
        return SafeFetchPlan(
            tool_name=tool_name,
            request=prepared,
            url_digest=hashlib.sha256(value.encode('utf-8')).hexdigest(),
            hostname=prepared.lease.hostname,
        )

    def execute(self, plan: SafeFetchPlan, request_id: Any) -> dict[str, Any]:
        try:
            document=self.transport.request_prepared(plan.request)
        except TimeoutError as exc:
            raise SafeFetchError("safe_fetch_timeout") from exc
        except (ValueError,OSError) as exc:
            raise SafeFetchError("safe_fetch_network_policy_denied") from exc
        if document.media_type == 'application/pdf':
            text=self.pdf_extractor(document.body,self.max_pdf_pages,self.max_text_chars)
        else:
            lowered=document.content_type.lower()
            if 'charset=' in lowered and not any(
                    name in lowered for name in ('charset=utf-8','charset="utf-8"','charset=us-ascii')):
                raise SafeFetchError("safe_fetch_charset_refused")
            try:
                text=document.body.decode('utf-8')
            except UnicodeDecodeError as exc:
                raise SafeFetchError("safe_fetch_text_rejected") from exc
            if len(text)>self.max_text_chars:
                raise SafeFetchError("safe_fetch_text_too_large")
        content_digest=hashlib.sha256(document.body).hexdigest()
        return {
            "jsonrpc":"2.0", "id":request_id,
            "result":{
                "content":[{"type":"text","text":text}],
                "isError":False,
                "_meta":{
                    "io.faseel.evilgum/provenance":{
                        "trust":"untrusted-external",
                        "openWorld":True,
                        "hostname":plan.hostname,
                        "urlSha256":plan.url_digest,
                        "contentSha256":content_digest,
                        "contentType":document.media_type,
                        "networkPolicy":"pinned-public-https",
                    }
                },
            },
        }
