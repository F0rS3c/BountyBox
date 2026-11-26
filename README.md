# BountyBox — The Bug Hunter's Toolbox

A complete, self-contained bug bounty web toolbox. Every tool runs **server-side in Node.js**, implemented from scratch in this repository with zero external binaries, no Go/Python dependencies, and no cloned third-party tools.

> **Permission Notice:** Only test targets you own or have permission to test. Respect the bug bounty program scope.

## Quickstart (2 steps)

1. Download or clone this repository.
2. Install dependencies and start the server:
   ```bash
   npm install && npm start
   ```
   Then open **http://localhost:3001** in your browser. (Set the `PORT` environment variable to change the port.)

## Architecture

- **Backend:** Node.js + Express (`server.js`), exposing `POST /api/tools/<tool-name>` endpoints with SSRF protection, per-IP rate limiting, and 10-second outbound request timeouts.
- **Frontend:** Static HTML/CSS/JS served from `public/` by the same Express server, with `localStorage` run history and `EN / FR / AR (RTL)` localization.
