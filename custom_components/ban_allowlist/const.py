"""Constants for Ban Allowlist."""

DOMAIN = "ban_allowlist"
TITLE = "Ban Allowlist"
SUBENTRY_DEVICE = "device"  # one protected device or network; its title is the name
# Up to 3.x the list was one {address: name} option. It is copied to subentries once and left in place for a downgrade.
CONF_OLD_LIST = "phones"
SIGNAL_CHANGED = f"{DOMAIN}_changed"
EVENT_PREVENTED = f"{DOMAIN}_prevented"
LOCK = f"{DOMAIN}_file_lock"
ISSUE_UNSUPPORTED = "unsupported_core"
ISSUE_BANS_OFF = "bans_off"
ISSUE_LEFT_OUT = "left_out"

# The widest networks that may be listed. Anything wider would switch the protection off for strangers too.
MIN_PREFIX = {4: 16, 6: 48}
