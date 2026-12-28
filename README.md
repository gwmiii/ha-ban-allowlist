# Ban Allowlist for Home Assistant

Home Assistant can block an IP address after too many failed logins. That's good protection, but it also catches your own phone when its app keeps retrying an expired login. Then you're locked out at home with a **403: Forbidden**, and editing `ip_bans.yaml` doesn't help until you restart.

**Ban Allowlist** lets you:

- choose devices that are **never blocked**, picked from a list
- **let a blocked device back in right away**, without a restart
- see which device was blocked, in a notification that names it when Home Assistant knows it
- use a sensor for dashboards and alerts

Everyone else is still banned as usual.

## Before you use it

**Anyone using a listed address can keep guessing passwords without ever being blocked.** Only list devices and networks you trust, use strong passwords, and turn on multi-factor authentication.

**Never list your reverse proxy** (Nginx, Traefik, Cloudflare Tunnel and so on). If Home Assistant isn't set up to [see the real address behind it](https://www.home-assistant.io/integrations/http/#reverse-proxies), every visitor from the internet seems to come from the proxy, and listing it would turn the protection off for all of them.

## What you need

- Home Assistant 2026.10 or newer
- A limit on failed logins. Home Assistant has none by default, and then it never blocks anyone:
  1. Go to **Settings → System → Network** and open **IP banning** under **HTTP server**.
  2. Make sure **Enable IP banning** is on, and turn **Unlimited login attempts** off.
  3. Set **Login attempts before ban** to 5, for example. Select **Save**, then **Save and restart**.
  4. When Home Assistant is back, it asks about the new settings. Tap **Confirm** within 5 minutes, or the change is undone.

  If you had `http:` in `configuration.yaml`, Home Assistant imported it once and ignores it now. Check that your limit is really on that page, then delete the `http:` block.

Without a limit you don't need this. Ban Allowlist tells you when you install it, when you open **Configure**, and under **Settings → System → Repairs**.

## Install

### From the Marketplace

The Marketplace is built into Home Assistant 2026.11 and newer, where it replaced HACS.

1. Go to **Settings → Marketplace**. You need to be an administrator. The first time, read the notice and select **I understand the risks and agree**.
2. Select **Add from link** in the upper-right corner. Under **GitHub link**, enter `https://github.com/gwmiii/ha-ban-allowlist` and select **Add**. If you're asked for a type, choose **Integration**. The first time, Home Assistant asks you to connect a GitHub account.
3. Open **Ban Allowlist** in the list, select **Install**, and **Install** again in the window. The setup page then opens by itself: select **Submit**, and go on with step 2 under **Set up**. If a restart is needed, a repair under **Settings → System → Repairs** reminds you and can do it for you.

Used the Marketplace before? [**Open Ban Allowlist there directly**](https://my.home-assistant.io/redirect/hacs_repository/?owner=gwmiii&repository=ha-ban-allowlist&category=integration).

**This page describes the test version, 4.1 beta.** The steps above give you the regular one. For the beta, open the ⋮ menu on Ban Allowlist's page in the Marketplace, choose **Install another version**, and pick the newest beta.

Still on 2026.10? If you have HACS, open it: menu (⋮) → **Custom repositories**, add the same address as an **Integration**, download it, and restart. If not, install by hand.

### By hand

1. Copy the folder `custom_components/ban_allowlist` into the `custom_components` folder next to your `configuration.yaml`.
2. Restart Home Assistant.

## Set up

1. If setup didn't open by itself, go to **Settings → Devices & services → Add integration** and choose **Ban Allowlist**.
2. On its page, tap **Add protected device**.
3. Pick a device from the list, or type its address. If you're holding the device you want to protect, choose **The device I'm using now** (it's there when you're at home and not connected through a proxy).
4. Check the name and address, and save. It works right away.

Every protected device has its own row, where you can edit or delete it.

**Give each one a fixed address in your router** (often called a DHCP reservation). Otherwise its address can change, and then it isn't protected any more.

The list shows devices that Home Assistant tracks by address, for example through your router's integration. If yours isn't there, look up its address in its Wi-Fi settings.

You can also protect a whole network, such as `192.168.1.0/24`. **That covers everything in it**, including a reverse proxy, and a router that makes visitors from the internet look local (NAT loopback). Protecting single devices is safer.

## Let a blocked device back in

When a device gets blocked, a notification tells you which one. Open Ban Allowlist, tap **Configure** (the gear), then **Let a blocked device back in**. Choose the device and tap **Submit**. There's no restart. Turn on **Never block them again** to protect it from now on.

**See what was blocked lately** lists the unprotected devices that were blocked in the last 2 days, or 30 if you ask for it, and lets you protect them. The list is kept only in your Home Assistant.

Addresses from outside your home get an extra warning before you can protect them, because they're usually strangers trying to break in.

## What it adds

| | |
|---|---|
| `sensor.ban_allowlist_banned_ips` | How many addresses are banned now, or unknown when IP banning is off. Attributes: `banned`, `never_banned` and `banning_enabled`. |
| `binary_sensor.ban_allowlist_ip_banning` | Whether Home Assistant's own IP banning is on. |
| Event `ban_allowlist_prevented` | Fired instead of a ban. Data: `ip` and `attempts`. |
| Notifications | One when a device is blocked, with how to let it back in. One when a protected device keeps failing to log in. |

Example: tell me each time an address gets banned. Replace `notify.notify` with your own notify action.

```yaml
triggers:
  - trigger: state
    entity_id: sensor.ban_allowlist_banned_ips
conditions:
  - "{{ trigger.to_state.state | int(0) > trigger.from_state.state | int(0) }}"
actions:
  - action: notify.notify
    data:
      message: "Banned: {{ state_attr('sensor.ban_allowlist_banned_ips', 'banned') | join(', ') }}"
```

## If a listed device keeps failing to log in

The list stops the lockout, not the cause. Look in the Home Assistant log for *Login attempt or request with invalid authentication*. It's usually an app with an old sign-in: log out of it and back in.

## How it works, and what could break it

Home Assistant has no official way to do this, so the integration wraps the one internal function that adds a ban. A future Home Assistant version could change that function. Ban Allowlist checks for it at every start. If it doesn't recognise what it finds, it changes nothing, and tells you under **Repairs** that your addresses are no longer protected from bans.

Removing the integration puts everything back the way it was.

## Development

```bash
pip install -r requirements_test.txt
pytest
```

The tests make real failed logins against a real Home Assistant web server.

## Support

Ban Allowlist is free. If it saved you from a lockout, you can [buy me a coffee](https://buymeacoffee.com/gwmiii).

## License

Copyright (C) 2026 gwmiii

[GNU General Public License v3.0](LICENSE). You can use, change and share this. If you share it, changed or not, you have to pass it on under the same license, with the source code. There is no warranty.

Version 4.0.0 was released under the MIT license.
