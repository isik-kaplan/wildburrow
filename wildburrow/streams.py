import asyncio
from collections.abc import Callable

from wildburrow.core.types import StreamReader, StreamWriter

CHUNK = 65536


async def _pipe(src: StreamReader, dst: StreamWriter, heard: Callable[[], None] = lambda: None) -> None:
    while chunk := await src.read(CHUNK):
        heard()
        dst.write(chunk)
        await dst.drain()
    if dst.can_write_eof():
        dst.write_eof()
        await dst.drain()
    else:
        dst.close()


async def relay(
    a: tuple[StreamReader, StreamWriter], b: tuple[StreamReader, StreamWriter], linger: float | None = None
) -> None:
    """Copies both ways until both sides are done sending. With `linger`, once `a` is done, `b` may go that many seconds
    without a word before both are let go of: what `a` no longer answers isn't waited for forever."""
    loop = asyncio.get_running_loop()
    silence: asyncio.Timeout | None = None
    done = False

    def from_now() -> None:
        """Gives `b` `linger` seconds from now, once `a` is done and `b`'s side is being copied."""
        if linger is not None and done and silence is not None:
            silence.reschedule(loop.time() + linger)

    async def forth() -> None:
        nonlocal done
        await _pipe(a[0], b[1])
        done = True
        from_now()

    async def back() -> None:
        nonlocal silence
        try:
            async with asyncio.timeout(None) as silence:
                from_now()
                await _pipe(b[0], a[1], from_now)
        finally:
            # A finished timeout can't be changed.
            silence = None

    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(forth())
            group.create_task(back())
    # Silence too long is a TimeoutError, which is an OSError too.
    except* OSError:
        pass
    finally:
        a[1].close()
        b[1].close()
