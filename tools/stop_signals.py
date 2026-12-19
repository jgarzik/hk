"""SIGTERM and SIGHUP end a harness as Ctrl-C does: through its `finally`
and `with` blocks, so no QEMU and no temporary directory is left."""
import signal
import sys


def exit_on_signals() -> None:
    for sig in (signal.SIGTERM, signal.SIGHUP):
        # Ignored stays ignored (nohup)
        if signal.getsignal(sig) is signal.SIG_DFL:
            signal.signal(sig, lambda n, _frame: sys.exit(128 + n))
