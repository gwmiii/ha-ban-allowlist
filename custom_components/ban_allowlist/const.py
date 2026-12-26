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

# What a home network looks like. Anything else needs an extra yes before it is protected. That includes 172.17 to 172.31,
# where Docker puts add-ons and proxies, and this machine's own address: protecting a proxy protects everyone behind it.
HOME_NETWORKS = ("10.0.0.0/8", "172.16.0.0/16", "192.168.0.0/16", "fc00::/7", "fe80::/10")
