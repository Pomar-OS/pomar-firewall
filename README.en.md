[🇧🇷 Português](README.md) · 🇺🇸 English

# Pomar Firewall

The Mac-style firewall in Settings ▸ Network: on/off, block all incoming, allowed services and stealth mode.

Part of **[Pomar OS](https://github.com/Pomar-OS/pomar-os)**, which brings the Mac way of working to any computer running Ubuntu 24.04, especially old Macs. Development happens in `pomar-os`; this repository is a copy synced on every release, for anyone who wants to study or reuse just this program. The interface is in Brazilian Portuguese (in Pomar OS this app is called **Firewall**).

![Firewall](https://raw.githubusercontent.com/Pomar-OS/pomar-os/main/docs/imagens/firewall.webp)

## What it does

- Built on Ubuntu's ufw; changes ask for your password (polkit)
- Block all incoming connections; allowed services; stealth mode (does not answer ping)
- Remote access (SSH), if present, is never blocked, so you cannot lock yourself out

## Use

The easiest way is to install the whole of Pomar OS: see the [install guide](https://github.com/Pomar-OS/pomar-os/blob/main/docs/INSTALL.en.md).

To study or run just this program on Ubuntu 24.04 with KDE Plasma 5, the code is in `src/` (with `src/comum/`, the library shared by the apps). Dependencies for each app are listed in step `75-macos.sh` of pomar-os.

The names shown on screen come from the brand package (`src/comum/marca.py`).

## Tests

The `teste_*.py` files run headless (`QT_QPA_PLATFORM=offscreen`) with fake data and services.

## License and authors

GPL-3.0. Created by **Alan Grossi** and **Claude** (Anthropic), 2026.

