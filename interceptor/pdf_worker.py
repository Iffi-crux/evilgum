"""Resource-bounded subprocess entrypoint for untrusted PDF text extraction."""
from __future__ import annotations

import io
import json
import sys


def main() -> int:
    try:
        max_pages,max_chars=(int(sys.argv[1]),int(sys.argv[2]))
        raw=sys.stdin.buffer.read()
        from pypdf import PdfReader
        reader=PdfReader(io.BytesIO(raw), strict=True)
        if reader.is_encrypted or len(reader.pages)>max_pages:
            return 2
        chunks=[]
        total=0
        for page in reader.pages:
            text=page.extract_text() or ""
            total+=len(text)
            if total>max_chars:
                return 2
            chunks.append(text)
        sys.stdout.write(json.dumps({"text":"\n\n".join(chunks)},separators=(',',':')))
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
