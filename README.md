# RepoGuard AI

**Challenge 4: Developer Tools & AI Engineering (PromptWars)**

RepoGuard AI is a lightweight, high-contrast web application for automated code auditing, security scanning, complexity analysis, refactoring, and unit test generation across **Python**, **JavaScript**, and **HTML/CSS**, powered by the official **`@google/genai`** SDK (`gemini-2.5-flash`) through a dedicated backend `POST /api/analyze` endpoint.

---

## Challenge 4 Alignment

| Requirement | Implementation |
| --- | --- |
| **1. Bug & Complexity Check** | Structured Gemini output analyzes logic errors, off-by-one/null edge cases, Big-O time & space complexity, and optimal target complexity. |
| **2. Security Audit** | Combines deterministic static pre-checks (`lib/validation.js`) with Gemini deep semantic auditing for hardcoded API keys/secrets (redacted in output), SQL/command/code injection, DOM XSS, and strict input validation gaps. |
| **3. Refactored Code & Unit Tests** | Generates clean, hardened refactored code plus runnable unit tests (`pytest`, `node:test`, or DOM/accessibility checks) with **one-click Copy buttons** and a **Copy Full Markdown Report** action. |
| **4. Accessibility & High Contrast** | Semantic HTML5 (`<header>`, `<main>`, `<section>`, `<footer>`), skip-to-content link, `aria-label` on interactive controls, `aria-live` status updates, prominent `:focus-visible` keyboard focus rings, and WCAG-friendly High-Contrast Dark & Light themes. |
| **5. Lightweight & Secure Repo** | Zero frontend bundler bloat and a single runtime dependency (`@google/genai`), keeping the repository well under 10 MB. `GEMINI_API_KEY` is read strictly on the backend from environment variables, and `.gitignore` excludes `.env*`, `node_modules/`, and build outputs. |

---

## Project Structure

```text
repoguard-ai/
├── api/
│   ├── analyze.js         # POST /api/analyze Vercel/Node default serverless handler
│   └── health.js          # GET /api/health Vercel/Node readiness endpoint
├── lib/
│   ├── analyzer.js        # @google/genai structured audit engine + result normalizer
│   ├── env.js             # Zero-dependency .env loader (never overrides host env vars)
│   └── validation.js      # Strict payload validation + deterministic security pre-checks
├── public/
│   ├── index.html         # Semantic, accessible UI
│   ├── styles.css         # High-contrast dark/light theme & keyboard focus styles
│   └── app.js             # XSS-safe DOM rendering, samples, and one-click copy actions
├── tests/
│   └── validation.test.js # Unit tests using Node's built-in node:test runner
├── .env.example           # Environment template (copy to .env locally)
├── .gitignore             # Excludes .env*, node_modules/, dist/, build/, etc.
├── .vercelignore          # Excludes local-only server.js, tests/, and .env* on Vercel
├── package.json           # Single production dependency: @google/genai
├── server.js              # Local HTTP server with security headers & rate limiting
└── vercel.json            # Vercel static (public/) + serverless (/api/*) config & headers
```

---

## Quick Start & Setup

### Prerequisites
- **Node.js 20+** (recommended: Node.js 20 LTS or 22 LTS)
- A Google Gemini API key from [Google AI Studio](https://aistudio.google.com/)

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and add your Gemini API key:
```bash
cp .env.example .env
```
Then edit `.env`:
```env
GEMINI_API_KEY=your_actual_gemini_api_key
GEMINI_MODEL=gemini-2.5-flash
PORT=3000
```
> **Security Note:** Never commit `.env` or hardcode API keys in source files. `.gitignore` excludes all `.env*` files except `.env.example`.

### 3. Run the Application
```bash
npm start
```
Open `http://127.0.0.1:3000` in your browser.

For development with automatic reload on file changes:
```bash
npm run dev
```

### 4. Run Unit Tests
```bash
npm test
```

### 5. Deploy to Vercel
`vercel.json` configures `public/` as the static `outputDirectory` and routes `/api/analyze` and `/api/health` to the ESM serverless handlers in `api/`.
1. Import the repository into Vercel.
2. Add `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`) under **Project Settings → Environment Variables**.
3. Deploy — `/` serves `public/index.html` and `POST /api/analyze` routes to `api/analyze.js`.

---

## API Endpoints

- `GET /api/health` — Returns backend readiness (`configured: true/false`), active model, max input size, and supported languages without exposing any secret values.
- `POST /api/analyze` — Accepts `{ "code": "...", "language": "python" | "javascript" | "html-css", "focus": "all" | "bugs" | "security" | "refactor" }`. Enforces strict JSON validation, a 64 KB body limit, a 25,000-character code limit, and sliding-window rate limiting.
