import asyncio

from fastapi import HTTPException, Request, status

BODY_TIMEOUT_SECONDS = 15


async def read_body(request: Request, max_bytes: int) -> bytes:
    # Counts the bytes received, because Content-Length can be missing or wrong.
    body = bytearray()
    try:
        async with asyncio.timeout(BODY_TIMEOUT_SECONDS):
            async for chunk in request.stream():
                body += chunk
                if len(body) > max_bytes:
                    raise HTTPException(413, "Request body too large")
    except TimeoutError:
        raise HTTPException(
            status.HTTP_408_REQUEST_TIMEOUT, "Request body timed out"
        ) from None
    return bytes(body)
