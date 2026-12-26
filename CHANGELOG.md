# Changelog

## 4.1.0 (beta)

- See what was blocked in the last 2 days (or 30), and protect a device from there
- An extra warning before you can protect an address from outside your home
- Says so on the setup and Configure screens when Home Assistant's IP banning is off, with a new sensor for it. The banned count is then unknown instead of 0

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
