# Phase 1 MVP Plan: Free Gamified Cybersecurity Learning PWA

Status: draft for review. Scope: Red Team and Blue Team tracks, levels L1 to L3.

## 1. Goal and success criteria

Ship a free, installable, offline-capable PWA where a learner picks Red or Blue, works through short interactive lessons, and gets an explained reason for every mistake. Phase 1 is a content-and-loop validation, not a platform.

Phase 1 is done when:
- A new user can install the PWA and finish L1 of either track with no account and no network after first load.
- Every question has authored "here's why" feedback for the right answer and for each wrong option.
- At least 3 users outside the author finish a track level and the author can see which questions they miss most.
- Lighthouse PWA, accessibility and performance checks pass (targets in section 9).

Non-goals for phase 1 are listed in section 8. If a feature is not in section 3 it is deferred.

## 2. Guiding decisions

1. **No backend in phase 1.** Progress lives on the device. This removes auth, hosting cost, privacy review and an attack surface from the MVP. The trade-off is that progress does not sync across devices; export/import covers the gap.
2. **Content is code.** Lessons are files in the repo, schema-validated in CI, reviewed by PR. Technical accuracy is the product, so content gets the same review as code.
3. **Everything is simulated and safe.** No lesson sends traffic to real systems or ships working weaponised payloads. Red Team exercises run against in-browser simulations and deliberately vulnerable toy snippets. Blue Team exercises use bundled, synthetic logs.
4. **Every lesson links offense to detection.** Red lessons end with "what this looks like in the logs". Blue lessons start from the log artifact and ask what produced it. This is the differentiator and the content rule, not decoration.
5. **Web build is the single source of truth.** Capacitor later wraps the same build, so nothing in phase 1 may depend on browser-only hacks that Capacitor cannot host.

## 3. Phase 1 feature list

### Must have
| # | Feature | Notes |
|---|---------|-------|
| F1 | Track picker (Red / Blue) and level map L1 to L3 | Both tracks visible; switching is free. Levels unlock sequentially inside a track. |
| F2 | Lesson player | Short lesson = 1 concept card sequence + 4 to 8 exercises. Target 5 to 8 minutes. |
| F3 | Exercise types (4) | Multiple choice, multi-select, order/sequence, "spot it in the log" (tap the suspicious line). More types are deferred. |
| F4 | Mistake feedback with explanations | Section 6. The core feature. |
| F5 | XP, streak, level completion | Light gamification: XP per correct first-try answer, daily streak, level badge on completion. No leaderboards, no hearts or paywalled lives. |
| F6 | Review queue | Missed questions return in a later session via a simple spaced-repetition schedule (Leitner boxes). |
| F7 | Local progress and export/import | IndexedDB persistence, plus JSON export/import as the only backup path. |
| F8 | PWA shell | Installable, precached app shell and all lesson content, offline after first load, update prompt on new version. |
| F9 | Accessibility baseline | Keyboard operable, screen-reader labels, no colour-only feedback, reduced-motion respect. |
| F10 | Privacy-friendly analytics | Cookieless, aggregate counts only (lesson completed, question missed by id). No user identifiers. Needed to find bad questions. |

### Should have (cut first if time is short)
- Glossary popovers for terms inside lessons.
- Dark/light theme (dark default, terminal-inspired and minimal to match zephryx.in).
- "Report an error in this question" link that opens a prefilled GitHub issue.

### Content scope for phase 1
Indicative, to be refined during authoring. Each level is 4 to 6 lessons.

**Red Team**
- L1 Foundations: how the web and networks work, recon basics (passive vs active), HTTP requests, what a vulnerability is.
- L2 Core web and system flaws: injection (SQLi, command injection) concepts, XSS, broken access control/IDOR, auth weaknesses, password attacks in concept.
- L3 Attack chains: initial access to privilege escalation as a narrative, basic AD attack path concepts, reporting findings.

**Blue Team**
- L1 Foundations: CIA triad, logs and where they come from, what a SIEM does, alert vs incident.
- L2 Detection and triage: reading web, auth and endpoint logs, false positive vs true positive, building a basic detection rule in pseudo-query form.
- L3 Investigation: correlating events into a timeline, mapping to MITRE ATT&CK, containment decisions, writing an incident summary.

A shared "paired" lesson per level shows the same attack from both sides (the offense/detection rule above).

## 4. Tech stack

| Concern | Choice | Why |
|---------|--------|-----|
| Language | TypeScript (strict) | Typed content schema catches authoring mistakes. |
| UI | React + Vite | Fast dev loop, mature PWA tooling, and Capacitor wraps a Vite build directly. |
| PWA | `vite-plugin-pwa` (Workbox) | Precache shell and content, update flow. |
| Routing | React Router (client-side, hash or history with SPA fallback) | Works inside Capacitor later. |
| State | Zustand for UI state; Dexie (IndexedDB) for persisted progress | Offline-first, no server. |
| Content format | YAML or JSON lesson files, validated by Zod at build time | Diff-friendly, no runtime parsing surprises. Prose in Markdown fields. |
| Styling | Plain CSS with variables (or a small utility layer) | Keep bundle small; terminal-inspired, minimal. |
| Tests | Vitest (unit, SRS logic, content schema), Playwright (core flow + offline) | Content validation runs in CI on every PR. |
| Hosting | Cloudflare Pages (static) with strict security headers and CSP | Free, fast, no servers to run. |
| Analytics | Cookieless self-describing events (e.g. Plausible or Cloudflare Web Analytics) | No PII. Final pick during build. |

Open choices flagged for the owner: UI framework preference (React assumed), and whether to author content in YAML or MDX.

## 5. Lesson and level data model

Content is a tree: Track > Level > Lesson > Step. IDs are stable strings and never reused, because progress and analytics key off them.

```ts
type TrackId = "red" | "blue";

interface Track { id: TrackId; title: string; levels: LevelId[]; }

interface Level {
  id: string;            // "red-l1"
  track: TrackId;
  order: 1 | 2 | 3;
  title: string;
  summary: string;
  lessons: LessonId[];   // ordered
  unlock: { requires: string[] };  // level ids; empty for L1
}

interface Lesson {
  id: string;            // "red-l1-recon-basics"
  level: string;
  title: string;
  estMinutes: number;
  objectives: string[];
  tags: string[];        // topic and ATT&CK technique ids, e.g. "T1190"
  pairedWith?: string;   // lesson id on the other track
  steps: Step[];         // cards and exercises interleaved
  version: number;       // bump when content changes materially
}

type Step = ConceptCard | Exercise;

interface ConceptCard { kind: "card"; id: string; body: string /* markdown */; }

interface BaseExercise {
  kind: "exercise";
  id: string;            // stable, used for SRS + analytics
  type: "mcq" | "multi" | "order" | "logspot";
  prompt: string;
  xp: number;
  difficulty: 1 | 2 | 3;
  explanation: string;   // shown whether right or wrong: the underlying idea
}

interface McqExercise extends BaseExercise {
  type: "mcq" | "multi";
  options: { id: string; text: string; correct: boolean;
             why: string;             // REQUIRED: why this option is right/wrong
             misconception?: string;  // tag, e.g. "confuses-encoding-with-encryption"
           }[];
}

interface OrderExercise extends BaseExercise {
  type: "order";
  items: { id: string; text: string }[];
  correctOrder: string[];
  whyOrder: string;
}

interface LogSpotExercise extends BaseExercise {
  type: "logspot";
  lines: { id: string; text: string; suspicious: boolean; why: string }[];
}
```

Persisted learner state (IndexedDB, never in content files):

```ts
interface Progress {
  lessonsCompleted: Record<string, { at: number; bestScore: number; contentVersion: number }>;
  xp: number;
  streak: { current: number; lastActiveDay: string };   // local date
  srs: Record<string, { box: 1|2|3|4|5; due: number; misses: number }>; // by exercise id
  mistakes: { exerciseId: string; optionId?: string; misconception?: string; at: number }[];
  settings: { theme: string; reducedMotion: boolean };
}
```

Rules enforced by the build-time validator:
- Every option and log line has a non-empty `why`. A question without explanations fails CI.
- IDs unique, `correctOrder` is a permutation of `items`, at least one correct option, unlock graph is acyclic.
- Each paired lesson points to an existing lesson on the other track.
- Changing a lesson's content bumps `version`; progress keeps completion but flags updated lessons.

## 6. In-lesson mistake feedback ("here's why")

Principle: a wrong answer is the best teaching moment, so feedback is authored per mistake, not generic.

**Flow for one exercise**
1. Learner answers and presses Check.
2. If correct: green state plus the exercise `explanation` (the concept in two or three sentences) and the `why` of the chosen option. XP awarded.
3. If wrong: the state is shown with text and icon, not colour alone. The panel shows:
   - **What you picked and why that is wrong**: the chosen option's `why`, written for that specific distractor.
   - **What is right and why**: the correct option's `why`.
   - **The underlying idea**: `explanation`.
   - If the option has a `misconception` tag, a one-line "common mix-up" label.
4. The learner can retry once for partial credit (the retry shows the same exercise again after the explanation, so it tests understanding rather than guessing). The missed exercise is written to `mistakes` and enters the review queue at box 1.
5. At lesson end, a summary lists missed questions grouped by misconception tag, with a link back to the relevant concept card.

**Per type**
- Multi-select: feedback is per option, so a partly right answer still explains each wrong tick and each missed correct option.
- Order: show the learner's order against the correct one and explain the first point where they diverge (`whyOrder`, with optional per-item notes).
- Log spot: every line carries a `why`, so tapping a benign line explains why it is normal, and a missed suspicious line explains the tell.

**Review queue** uses Leitner boxes (intervals 1, 2, 4, 8, 16 days). Wrong answer resets to box 1, right answer moves up one box. Review sessions show the same explanation panel. This is deliberately simple and deterministic, so it is easy to test.

**Authoring quality bar**: no "incorrect, try again" copy, explanations name the specific reasoning error, and the author's own answer key is reviewed against a primary source (RFC, vendor docs, MITRE ATT&CK, OWASP) noted in an optional `sources` field. Uncertain claims are not shipped.

**Using mistakes data**: aggregate analytics events record exercise id and option id on misses. Questions with miss rate over a threshold are queued for rewrite, since a high miss rate often means a bad question rather than a hard concept.

## 7. Delivery plan and milestones

| Milestone | Contents |
|-----------|----------|
| M0 Scaffold | Vite + React + TS app, PWA plugin, CI, CSP/headers, schema + validator, deploy preview. |
| M1 Core loop | Lesson player, MCQ type, feedback panel, XP, local progress. One real Red lesson and one Blue lesson end to end. |
| M2 Full mechanics | Remaining exercise types, streak, review queue, level map and unlocking, export/import. |
| M3 Content | Author Red L1 to L3 and Blue L1 to L3, with the paired lessons. This is the largest block of work. |
| M4 Hardening | Offline and install testing, accessibility pass, Lighthouse targets, analytics, error-report link. |
| M5 Soft launch | Small group of testers, fix worst questions from miss data, public release. |

Content authoring, not code, is the schedule risk. Cap scope by shipping fewer, better lessons per level before adding breadth.

## 8. Deferred to later phases

Explicitly **not** in phase 1:
- **Native app via Capacitor** (iOS and Android wrappers, native plugins, push notifications). Planned for a later phase once the web loop is validated. The Vite build is already Capacitor-compatible, so no rewrite is expected.
- **Store publishing** (Apple App Store, Google Play): developer accounts, store listings, review compliance, signing, screenshots and privacy labels.
- Accounts, login, cloud sync and cross-device progress.
- Leaderboards, friends, social features, certificates.
- Interactive hands-on labs: embedded terminals, WebAssembly sandboxes, or hosted vulnerable targets. Phase 1 uses static simulations only.
- Additional levels beyond L3, extra tracks, and more exercise types (code fix, drag-to-match, free-text with grading).
- Content localisation (e.g. Hinglish) and a contributor workflow for outside authors.
- Monetisation of any kind. The product is free; any future funding path is a separate decision.

## 9. Quality targets

- Lighthouse: PWA installable, Accessibility 95+, Performance 90+ on mid-range mobile.
- First load including all L1 content under roughly 1 MB gzipped; remaining content lazy-cached.
- CI gates: type check, lint, content validator, unit tests, one Playwright offline test.
- Security: strict CSP, no third-party scripts beyond the analytics snippet, no user-generated content rendered as HTML, dependency audit in CI.

## 10. Risks and open questions

| Risk or question | Mitigation or decision needed |
|------------------|-------------------------------|
| Content volume (six levels of accurate material) dominates the schedule. | Ship L1 of both tracks first, treat L2 and L3 as incremental releases. |
| Technical errors in explanations hurt credibility. | Source field, review pass before merge, in-app error report link, miss-rate monitoring. |
| Offensive content misuse. | Concepts and simulated exercises only, no weaponised payloads, no instructions targeting real systems. |
| Local-only progress is lost on cleared browser data. | Export/import in F7 and a clear warning in the UI. |
| iOS PWA storage eviction (Safari may purge storage for rarely used sites). | Prompt to install to home screen, export reminder, revisit when Capacitor lands. |

Decisions needed from the owner: confirm React + Vite, YAML vs MDX content format, repo layout (this repo versus a new app repo, since this one currently holds the profile README), app name and domain (for example a subdomain of zephryx.in), and the analytics provider.
