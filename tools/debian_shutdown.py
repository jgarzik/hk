"""Recognize a sysvinit runlevel 0 shutdown in a Debian serial log."""

# Any one will do. The first two can be lost on Linux as on hk: init may
# flush the console after its runlevel message, and startpar relays the
# halt script's banner from a pty while halt powers the machine off. The
# swap script's line comes well before that race.
BANNERS = ("Will now halt.", "Switching to runlevel: 0", "Deactivating swap")


def shutdown_seen(text: str) -> bool:
    """Whether `text` shows the runlevel 0 scripts running."""
    return any(banner in text for banner in BANNERS)
