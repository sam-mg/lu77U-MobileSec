# lu77U-MobileSec

**The Only Mobile Security Tool Which You Need.** A comprehensive mobile
security analysis framework that provides advanced APK
analysis, multi-framework detection, and professional reporting - driven from a
**local web dashboard** in your browser.

## Overview - Click Below [↘️](https://youtu.be/BXUWfv8SFUE)

[![Watch the Overview
Video](https://img.youtube.com/vi/BXUWfv8SFUE/maxresdefault.jpg)](https://youtu.be/BXUWfv8SFUE)

## Installation

```bash
pip install lu77U-MobileSec
```

Semgrep and mitmproxy are optional add-ons, left out of the default install
because their pinned dependencies carry known vulnerabilities this tool never
reaches. Add them for the Semgrep pass and the HTTPS interception check:

```bash
pip install "lu77U-MobileSec[semgrep,mitmproxy]"
```

## Usage

`lu77U-MobileSec` is a local web application. Running it starts a server on
`127.0.0.1` and opens the dashboard in your default browser - there is no
terminal menu anymore.

```bash
# Launch the web dashboard
lu77U-MobileSec

# Same, but also stream verbose analysis logs to the terminal
lu77U-MobileSec -V

# Show help
lu77U-MobileSec -h

# Show version
lu77U-MobileSec -v
```

<p align="right">
  <img
    src="https://wakatime.com/badge/user/f5bf5341-405c-480f-bd76-40a5c1a8ada9/project/bf85413c-ecef-42cb-a459-a8677138ea8b.svg?style=for-the-badge"
    alt="WakaTime Repo Image" />
</p>
