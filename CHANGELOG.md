# Changelog

## 4.1.0

- See what was blocked in the last 2 days (or 30), and protect a device from there
- An extra warning before you can protect an address from outside your home
- Says so on the setup and Configure screens when Home Assistant's IP banning is off, with a new sensor for it. The banned count is then unknown instead of 0
- An extra warning before you can protect your router, a trusted proxy or Home Assistant itself
- Right instructions for turning the limit on failed logins on
- Stops, and says so under Repairs, if a Home Assistant update changes how bans are added, instead of making them fail
- Blocks from before you removed the limit can be lifted, and count in the sensor
- A second block no longer replaces the notification about the first
- Tells you when a lifted block will come back, because `ip_bans.yaml` couldn't be changed
- New event `ban_allowlist_banned`. The old example automation could send false alerts after a restart: see the README
- Devices that aren't home no longer lend their name to another one with the same address
- Works in homes that use 172.17 to 172.31 addresses
- A damaged list of what was blocked lately no longer stops the protection
- The list of blocked devices stays usable after thousands of blocks: it has every home network address, and the newest 100 from the internet
- The warning about `ip_bans.yaml` names every address that would come back, and goes away once lifting them worked
- A Buy me a coffee link in Configure

## 4.0.1

- The license is now GPL-3.0 (was MIT)

## 4.0.0

- Every protected device has its own row, with its own edit and delete
- Pick devices from a list instead of typing addresses, including the one you're using now
- One screen to let blocked devices back in
- Notifications name the device and say what to do
- Plainer wording everywhere
- Your existing list moves over by itself

## 3.0.0

First public release.

- Whole networks as well as single addresses, IPv4 and IPv6
- Tells you under Repairs when IP banning is off, or when a Home Assistant update changed something this relies on
- Safer rewriting of `ip_bans.yaml`
- Tests against a real Home Assistant web server
- Settings from 2.x carry over. The old `ban_allowlist:` block in `configuration.yaml` is no longer read: delete it.
