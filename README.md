# Video Downloader

A native Mac app for downloading videos with yt-dlp. Paste a video or playlist link, choose a quality for each video, and manage the downloaded files alongside the queue.

![Mac app showing download progress for one video, a completed queue entry, and the downloads folder](docs/mac-app.png)

*The Mac interface with sample queue entries and files.*

## Download on macOS

1. Copy one or more video links, one per line, and click **Paste & Download**. A playlist expands into individual queue entries that share a destination folder.
2. Use the five-second countdown to change a video's quality. The default is 1080p. The toolbar's default-quality menu also controls parallel downloads and the browser used for cookies (Firefox, Chrome, or Safari).
3. Use the folder menu to choose a download location. Select files to reveal them in Finder, share them with AirDrop, or copy or move them to a drive in the **USB drives** panel.

## Build the Mac app

Use macOS 13 or later with the Xcode Command Line Tools installed. Install the download and media tools using Homebrew, then build from the repository root.

```sh
brew install yt-dlp ffmpeg
app="Video Downloader.app"
mkdir -p "$app/Contents/MacOS"
swiftc -parse-as-library -target "$(uname -m)-apple-macos13.0" \
  Downloader.swift -o "$app/Contents/MacOS/Downloader"
codesign --force --sign - "$app"
open "$app"
```
