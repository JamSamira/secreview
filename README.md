# SecReview — Security Code Review Training

A gamified, browser-based training program for learning security code review skills. Built as interview prep for Staff Application Security Engineer roles.

## What's inside

- **Stage 1: 98 Code Snippet Challenges** across 14 days covering SQL injection, XSS, auth flaws, deserialization, SSRF, race conditions, and more — in Python, Ruby, and JavaScript
- **Stage 2: Multi-File Repo Investigation** (unlocks after Day 7)
  - 3 Repo Structure Academy lessons (Rails, Django, Express)
  - 8 synthetic repo exercises (difficulty 1-5) with file tree navigation
  - 5 zero-day simulator scenarios with CVE briefings
  - Adaptive coaching with personalized feedback
  - AI-limited interview mode
  - Growth tracking with XP, badges, and mastery charts

## Quick start

### GitHub Pages (no install)

Visit: `https://yourusername.github.io/secreview`

### Docker

```bash
docker compose up
# Open http://localhost:3030
```

### Just open the file

```bash
open index.html
# or any browser — it's all static HTML/CSS/JS
```

## Tech

Pure static site — no backend, no API keys, no build step.

- Vanilla JavaScript (no frameworks)
- highlight.js for syntax highlighting
- localStorage for all state persistence
- Inter + JetBrains Mono fonts (Google Fonts CDN)

## Progress & state

All progress is stored in browser localStorage (`secreview-state` for Stage 1, `secreview-stage2-state` for Stage 2). Use "Reset All Progress" on the dashboard to start over.
