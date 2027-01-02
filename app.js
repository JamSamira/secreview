/* ===== SecReview Game Engine ===== */

const LEVELS = [
  { name: 'Apprentice', xp: 0,     minAccuracy: 0 },
  { name: 'Scout',      xp: 500,   minAccuracy: 0 },
  { name: 'Hunter',     xp: 2000,  minAccuracy: 50 },
  { name: 'Guardian',   xp: 5000,  minAccuracy: 65 },
  { name: 'Sentinel',   xp: 12000, minAccuracy: 80 },
  { name: 'Expert',     xp: 25000, minAccuracy: 90 },
];

const DAY_META = [
  { day: 1,  title: 'Input Tracing Basics',         topic: 'Where does data come from?' },
  { day: 2,  title: 'SQL & Command Injection',       topic: 'Classic injection patterns' },
  { day: 3,  title: 'XSS & Template Injection',      topic: 'Output encoding & escaping' },
  { day: 4,  title: 'Auth & Session Security',       topic: 'What the code actually does' },
  { day: 5,  title: 'Authorization & Access Control', topic: 'IDOR & missing checks' },
  { day: 6,  title: 'Framework Methods That Fool You', topic: 'Rails, Django, Express' },
  { day: 7,  title: 'Crypto & Secrets',              topic: 'Keys, hashing, randomness' },
  { day: 8,  title: 'Deserialization & Prototype',   topic: 'Language-specific dangers' },
  { day: 9,  title: 'File Ops & SSRF',               topic: 'Server-side risks' },
  { day: 10, title: 'Race Conditions & Logic',       topic: 'What actually executes when' },
  { day: 11, title: 'The Deception Day',             topic: 'Looks secure, but isn\'t' },
  { day: 12, title: 'Multi-Vuln Review',             topic: 'Find ALL the bugs' },
  { day: 13, title: 'Real CVE Patterns',             topic: 'Based on actual vulnerabilities' },
  { day: 14, title: 'Final Assessment',              topic: 'Mixed, all difficulties' },
];

const CATEGORY_LABELS = {
  'input-tracing':     'Input Tracing',
  'sql-injection':     'SQL Injection',
  'command-injection': 'Command Injection',
  'xss':              'Cross-Site Scripting',
  'template-injection':'Template Injection',
  'broken-auth':      'Broken Authentication',
  'session':          'Session Security',
  'idor':             'IDOR',
  'missing-authz':    'Missing Authorization',
  'mass-assignment':  'Mass Assignment',
  'framework':        'Framework-Specific',
  'weak-crypto':      'Weak Cryptography',
  'hardcoded-secret': 'Hardcoded Secrets',
  'weak-random':      'Weak Randomness',
  'timing-attack':    'Timing Attack',
  'deserialization':  'Unsafe Deserialization',
  'prototype-pollution':'Prototype Pollution',
  'redos':            'ReDoS',
  'xxe':              'XXE',
  'path-traversal':   'Path Traversal',
  'file-upload':      'Unsafe File Upload',
  'ssrf':             'SSRF',
  'open-redirect':    'Open Redirect',
  'race-condition':   'Race Condition',
  'logic-bug':        'Logic Bug',
  'nosql-injection':  'NoSQL Injection',
  'multi-vuln':       'Multi-Vulnerability',
  'deceptive':        'Deceptive Pattern',
  'cve-pattern':      'Real CVE Pattern',
  'dom-xss':          'DOM XSS',
  'stored-xss':       'Stored XSS',
  'reflected-xss':    'Reflected XSS',
  'jwt':              'JWT Security',
  'oauth':            'OAuth Misconfig',
  'password-reset':   'Password Reset',
  '2fa-bypass':       '2FA Bypass',
  'privilege-escalation':'Privilege Escalation',
  'forced-browsing':  'Forced Browsing',
  'zip-slip':         'Zip Slip',
  'symlink-attack':   'Symlink Attack',
  'yaml-injection':   'YAML Injection',
  'xml-injection':    'XML Injection',
  'pickle':           'Unsafe Pickle',
  'double-spend':     'Double Spend',
  'toctou':           'TOCTOU',
  'business-logic':   'Business Logic',
  'ecb-mode':         'ECB Mode',
  'weak-hash':        'Weak Hashing',
  'dns-rebinding':    'DNS Rebinding',
  'log-injection':    'Log Injection',
  'info-disclosure':  'Information Disclosure',
  'supply-chain':     'Supply Chain',
  'graphql':          'GraphQL Abuse',
  'api-security':     'API Security',
  'rate-limiting':    'Rate Limiting',
  'type-confusion':   'Type Confusion',
  'chained-exploit':  'Chained Exploit',
};

const LANG_EXTENSIONS = {
  python: 'py',
  ruby: 'rb',
  javascript: 'js',
};

const BADGE_DEFS = [
  { id: 'first-blood',    icon: '&#129656;', name: 'First Blood',     desc: 'Complete your first challenge' },
  { id: 'perfect-day',    icon: '&#11088;',  name: 'Perfect Day',     desc: '100% accuracy on a full day' },
  { id: 'streak-5',       icon: '&#128293;', name: 'On Fire',         desc: '5 correct in a row' },
  { id: 'streak-10',      icon: '&#9889;',   name: 'Unstoppable',     desc: '10 correct in a row' },
  { id: 'streak-20',      icon: '&#128171;', name: 'Legendary',       desc: '20 correct in a row' },
  { id: 'polyglot',       icon: '&#127760;', name: 'Polyglot',        desc: 'Answer correctly in all 3 languages' },
  { id: 'week-1',         icon: '&#128218;', name: 'Week 1 Done',     desc: 'Complete days 1-7' },
  { id: 'halfway',        icon: '&#127939;', name: 'Halfway There',   desc: 'Complete 7 days' },
  { id: 'graduate',       icon: '&#127891;', name: 'Graduate',        desc: 'Complete all 14 days' },
  { id: 'injection-master', icon: '&#128137;', name: 'Injection Master', desc: '90%+ on injection challenges' },
  { id: 'framework-guru', icon: '&#9881;',   name: 'Framework Guru',  desc: '80%+ on framework challenges' },
  { id: 'speed-demon',    icon: '&#9889;',   name: 'Speed Demon',     desc: 'Complete a day in under 15 min' },
];

/* ===== STATE ===== */

function loadState() {
  const raw = localStorage.getItem('secreview-state');
  if (raw) return JSON.parse(raw);
  return {
    xp: 0,
    streak: 0,
    bestStreak: 0,
    completed: {},
    dayResults: {},
    badges: [],
    totalCorrect: 0,
    totalAnswered: 0,
    categoryStats: {},
    languageStats: {},
    sessionStartTimes: {},
  };
}

function saveState(state) {
  localStorage.setItem('secreview-state', JSON.stringify(state));
}

let STATE = loadState();
let currentDay = null;
let currentChallengeIndex = 0;
let sessionXP = 0;
let sessionCorrect = 0;
let sessionTotal = 0;
let sessionStartTime = null;
let newBadgesThisSession = [];
let sessionChallenges = [];
let challengeStartTime = null;
let challengeTimerInterval = null;
let challengeTimerPaused = false;
let challengeTimerPausedAt = null;
let challengeTimerPausedTotal = 0;

/* ===== HELPERS ===== */

function getAccuracy() {
  if (STATE.totalAnswered === 0) return 0;
  return Math.round((STATE.totalCorrect / STATE.totalAnswered) * 100);
}

function getLevel(xp) {
  const acc = getAccuracy();
  let level = LEVELS[0];
  for (const l of LEVELS) {
    if (xp >= l.xp && acc >= l.minAccuracy) level = l;
    else break;
  }
  return level;
}

function getNextLevel(xp) {
  const acc = getAccuracy();
  for (const l of LEVELS) {
    if (xp < l.xp || acc < l.minAccuracy) return l;
  }
  return null;
}

function getDayChallenges(day) {
  return CHALLENGES.filter(c => c.day === day).sort((a, b) => a.order - b.order);
}

function pickSessionChallenges(day) {
  const all = getDayChallenges(day);
  if (all.length <= 7) return all;
  const shuffled = all.slice().sort(() => Math.random() - 0.5);
  return shuffled.slice(0, 7).sort((a, b) => a.order - b.order);
}

function isDayUnlocked(day) {
  if (day === 1) return true;
  return STATE.dayResults[day - 1] !== undefined;
}

function isDayCompleted(day) {
  return STATE.dayResults[day] !== undefined;
}

function getDayStars(day) {
  const result = STATE.dayResults[day];
  if (!result) return 0;
  const pct = result.correct / result.total;
  if (pct >= 0.95) return 3;
  if (pct >= 0.7) return 2;
  if (pct >= 0.4) return 1;
  return 0;
}

function starsToString(count) {
  return '★'.repeat(count) + '☆'.repeat(3 - count);
}

function highlightCode(code, language) {
  const result = hljs.highlight(code, { language });
  return addLineNumbers(result.value);
}

function addLineNumbers(html) {
  const lines = html.split('\n');
  return lines.map((line, i) => {
    const num = String(i + 1).padStart(3, ' ');
    return `<span class="line-num" style="color:var(--text-muted);user-select:none;opacity:0.5;margin-right:16px;">${num}</span>${line}`;
  }).join('\n');
}

function shuffleArray(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

function formatTimer(ms) {
  const totalSec = Math.floor(ms / 1000);
  const min = Math.floor(totalSec / 60);
  const sec = totalSec % 60;
  return `${min}:${String(sec).padStart(2, '0')}`;
}

function startChallengeTimer() {
  challengeStartTime = Date.now();
  challengeTimerPaused = false;
  challengeTimerPausedAt = null;
  challengeTimerPausedTotal = 0;
  if (challengeTimerInterval) clearInterval(challengeTimerInterval);
  const timerEl = document.getElementById('ch-timer');
  const toggleEl = document.getElementById('ch-timer-toggle');
  timerEl.textContent = '0:00';
  timerEl.className = 'challenge-timer';
  if (toggleEl) {
    toggleEl.innerHTML = '&#9208;';
    toggleEl.title = 'Pause timer';
    toggleEl.style.display = '';
  }
  challengeTimerInterval = setInterval(() => {
    if (challengeTimerPaused) return;
    const elapsed = Date.now() - challengeStartTime - challengeTimerPausedTotal;
    timerEl.textContent = formatTimer(elapsed);
    const sec = elapsed / 1000;
    if (sec > 300) timerEl.className = 'challenge-timer slow';
    else if (sec > 120) timerEl.className = 'challenge-timer medium';
    else timerEl.className = 'challenge-timer fast';
  }, 1000);
}

function toggleChallengeTimer() {
  const toggleEl = document.getElementById('ch-timer-toggle');
  if (!toggleEl) return;
  if (challengeTimerPaused) {
    challengeTimerPausedTotal += Date.now() - challengeTimerPausedAt;
    challengeTimerPaused = false;
    challengeTimerPausedAt = null;
    toggleEl.innerHTML = '&#9208;';
    toggleEl.title = 'Pause timer';
  } else {
    challengeTimerPaused = true;
    challengeTimerPausedAt = Date.now();
    toggleEl.innerHTML = '&#9654;';
    toggleEl.title = 'Resume timer';
  }
}

function stopChallengeTimer() {
  if (challengeTimerInterval) {
    clearInterval(challengeTimerInterval);
    challengeTimerInterval = null;
  }
  if (challengeTimerPaused && challengeTimerPausedAt) {
    challengeTimerPausedTotal += Date.now() - challengeTimerPausedAt;
    challengeTimerPaused = false;
  }
  const toggleEl = document.getElementById('ch-timer-toggle');
  if (toggleEl) toggleEl.style.display = 'none';
  return challengeStartTime ? Date.now() - challengeStartTime - challengeTimerPausedTotal : 0;
}

function getTimeBadge(ms) {
  const sec = ms / 1000;
  if (sec <= 60) return '<span class="time-badge fast">Under 1 min</span>';
  if (sec <= 180) return '<span class="time-badge ok">' + formatTimer(ms) + '</span>';
  return '<span class="time-badge slow">' + formatTimer(ms) + '</span>';
}

/* ===== BADGE CHECKS ===== */

function checkBadges() {
  const earned = [];

  if (STATE.totalAnswered >= 1 && !STATE.badges.includes('first-blood')) {
    earned.push('first-blood');
  }

  Object.entries(STATE.dayResults).forEach(([day, r]) => {
    if (r.correct === r.total && !STATE.badges.includes('perfect-day')) {
      earned.push('perfect-day');
    }
  });

  if (STATE.bestStreak >= 5 && !STATE.badges.includes('streak-5')) earned.push('streak-5');
  if (STATE.bestStreak >= 10 && !STATE.badges.includes('streak-10')) earned.push('streak-10');
  if (STATE.bestStreak >= 20 && !STATE.badges.includes('streak-20')) earned.push('streak-20');

  const langCorrect = STATE.languageStats || {};
  const hasAll3 = ['python', 'ruby', 'javascript'].every(l =>
    langCorrect[l] && langCorrect[l].correct > 0
  );
  if (hasAll3 && !STATE.badges.includes('polyglot')) earned.push('polyglot');

  const completedDays = Object.keys(STATE.dayResults).map(Number);
  const doneWeek1 = [1,2,3,4,5,6,7].every(d => completedDays.includes(d));
  if (doneWeek1 && !STATE.badges.includes('week-1')) earned.push('week-1');
  if (completedDays.length >= 7 && !STATE.badges.includes('halfway')) earned.push('halfway');
  if (completedDays.length >= 14 && !STATE.badges.includes('graduate')) earned.push('graduate');

  const injCats = ['sql-injection', 'command-injection', 'nosql-injection'];
  const injStats = injCats.reduce((acc, cat) => {
    const s = STATE.categoryStats[cat] || { correct: 0, total: 0 };
    acc.correct += s.correct;
    acc.total += s.total;
    return acc;
  }, { correct: 0, total: 0 });
  if (injStats.total >= 5 && injStats.correct / injStats.total >= 0.9 && !STATE.badges.includes('injection-master')) {
    earned.push('injection-master');
  }

  const fwStats = STATE.categoryStats['framework'] || { correct: 0, total: 0 };
  if (fwStats.total >= 5 && fwStats.correct / fwStats.total >= 0.8 && !STATE.badges.includes('framework-guru')) {
    earned.push('framework-guru');
  }

  earned.forEach(id => {
    if (!STATE.badges.includes(id)) {
      STATE.badges.push(id);
      newBadgesThisSession.push(id);
    }
  });
}

/* ===== RENDER: DASHBOARD ===== */

function renderDashboard() {
  const level = getLevel(STATE.xp);
  const next = getNextLevel(STATE.xp);

  document.getElementById('total-xp').textContent = STATE.xp;
  document.getElementById('current-level').textContent = level.name;
  document.getElementById('best-streak').textContent = STATE.bestStreak;

  const accuracy = STATE.totalAnswered > 0
    ? Math.round((STATE.totalCorrect / STATE.totalAnswered) * 100) + '%'
    : '--%';
  document.getElementById('overall-accuracy').textContent = accuracy;

  document.getElementById('level-label').textContent = level.name;
  if (next) {
    const acc = getAccuracy();
    const accNeeded = next.minAccuracy > 0 ? ` & ${next.minAccuracy}%+ accuracy` : '';
    const accBlocked = acc < next.minAccuracy;
    document.getElementById('level-next-label').textContent =
      accBlocked
        ? `${next.name} needs ${next.minAccuracy}% accuracy (you: ${acc}%) & ${next.xp} XP`
        : `${next.name} at ${next.xp} XP${accNeeded}`;
    const xpPct = ((STATE.xp - level.xp) / (next.xp - level.xp)) * 100;
    document.getElementById('xp-progress').style.width = Math.min(xpPct, 100) + '%';
  } else {
    document.getElementById('level-next-label').textContent = 'Max level reached!';
    document.getElementById('xp-progress').style.width = '100%';
  }

  renderCalendar();
  renderMastery();
  renderLanguages();
  renderBadges();
}

function renderCalendar() {
  const grid = document.getElementById('calendar-grid');
  grid.innerHTML = '';

  DAY_META.forEach(meta => {
    const card = document.createElement('div');
    card.className = 'day-card';

    const unlocked = isDayUnlocked(meta.day);
    const completed = isDayCompleted(meta.day);
    const challenges = getDayChallenges(meta.day);

    if (!unlocked) card.classList.add('locked');
    if (completed) card.classList.add('completed');
    else if (unlocked && !completed) card.classList.add('current');

    const stars = getDayStars(meta.day);
    const starsStr = completed ? starsToString(stars) : '';
    const countStr = completed
      ? `${STATE.dayResults[meta.day].correct}/${STATE.dayResults[meta.day].total}`
      : `${challenges.length} challenges`;

    card.innerHTML = `
      <div class="day-number">Day ${meta.day}</div>
      <div class="day-title">${meta.title}</div>
      <div class="day-meta">
        <span>${countStr}</span>
        ${starsStr ? `<span class="day-stars">${starsStr}</span>` : ''}
      </div>
      ${!unlocked ? '<span class="day-lock-icon">&#128274;</span>' : ''}
    `;

    if (unlocked) {
      card.addEventListener('click', () => startSession(meta.day));
    }

    grid.appendChild(card);
  });
}

function renderMastery() {
  const grid = document.getElementById('mastery-grid');
  grid.innerHTML = '';

  const cats = Object.keys(CATEGORY_LABELS);
  const activeCats = cats.filter(c => {
    const s = STATE.categoryStats[c];
    return s && s.total > 0;
  });

  if (activeCats.length === 0) {
    grid.innerHTML = '<p style="color:var(--text-muted);font-size:0.85rem;">Complete challenges to see mastery stats</p>';
    return;
  }

  activeCats.forEach(cat => {
    const s = STATE.categoryStats[cat];
    const pct = Math.round((s.correct / s.total) * 100);
    const colorClass = pct >= 80 ? 'green' : pct >= 50 ? 'yellow' : 'red';

    const card = document.createElement('div');
    card.className = 'mastery-card';
    card.innerHTML = `
      <span class="mastery-name">${CATEGORY_LABELS[cat] || cat}</span>
      <div class="mastery-bar-container">
        <div class="mastery-bar ${colorClass}" style="width:${pct}%"></div>
      </div>
      <span class="mastery-pct">${pct}% (${s.correct}/${s.total})</span>
    `;
    grid.appendChild(card);
  });
}

function renderLanguages() {
  const grid = document.getElementById('language-grid');
  grid.innerHTML = '';

  const langs = ['python', 'ruby', 'javascript'];
  const colors = { python: 'blue', ruby: 'red', javascript: 'yellow' };

  langs.forEach(lang => {
    const s = STATE.languageStats[lang] || { correct: 0, total: 0 };
    const pct = s.total > 0 ? Math.round((s.correct / s.total) * 100) : 0;

    const card = document.createElement('div');
    card.className = 'lang-card';
    card.innerHTML = `
      <span class="lang-name">${lang.charAt(0).toUpperCase() + lang.slice(1)}</span>
      <div class="mastery-bar-container">
        <div class="mastery-bar ${colors[lang]}" style="width:${pct}%"></div>
      </div>
      <span class="mastery-pct">${s.total > 0 ? pct + '% (' + s.correct + '/' + s.total + ')' : 'Not started'}</span>
    `;
    grid.appendChild(card);
  });
}

function renderBadges() {
  const grid = document.getElementById('badges-grid');
  grid.innerHTML = '';

  BADGE_DEFS.forEach(b => {
    const earned = STATE.badges.includes(b.id);
    const card = document.createElement('div');
    card.className = `badge-card ${earned ? 'earned' : 'unearned'}`;
    card.title = b.desc;
    card.innerHTML = `
      <span class="badge-icon">${b.icon}</span>
      <span class="badge-name">${b.name}</span>
    `;
    grid.appendChild(card);
  });
}

/* ===== SESSION ===== */

function startSession(day) {
  currentDay = day;
  currentChallengeIndex = 0;
  sessionXP = 0;
  sessionCorrect = 0;
  sessionTotal = 0;
  sessionStartTime = Date.now();
  newBadgesThisSession = [];
  sessionChallenges = pickSessionChallenges(day);

  const meta = DAY_META.find(m => m.day === day);
  document.getElementById('session-day-label').textContent = `Day ${day}`;
  document.getElementById('session-topic-label').textContent = meta.title;

  showView('view-session');
  renderChallenge();
}

function renderChallenge() {
  const challenges = sessionChallenges;
  const ch = challenges[currentChallengeIndex];
  if (!ch) {
    endSession();
    return;
  }

  const total = challenges.length;
  document.getElementById('session-counter').textContent = `${currentChallengeIndex + 1} / ${total}`;
  document.getElementById('session-progress-fill').style.width =
    ((currentChallengeIndex) / total * 100) + '%';

  document.getElementById('ch-lang').textContent = ch.language;
  document.getElementById('ch-diff').textContent = '★'.repeat(ch.difficulty) + '☆'.repeat(5 - ch.difficulty);
  document.getElementById('ch-cat').textContent = CATEGORY_LABELS[ch.category] || ch.category;
  document.getElementById('ch-title').textContent = ch.title;
  document.getElementById('ch-filename').textContent =
    (ch.filename || ch.title.toLowerCase().replace(/[^a-z0-9]+/g, '_')) + '.' + LANG_EXTENSIONS[ch.language];

  const codeEl = document.getElementById('ch-code');
  codeEl.innerHTML = highlightCode(ch.code, ch.language);

  document.getElementById('vuln-indicator').style.display = 'none';

  const optionsGrid = document.getElementById('options-grid');
  const shuffled = ch.shuffleOptions !== false ? shuffleArray(ch.options) : ch.options;
  optionsGrid.innerHTML = '';

  shuffled.forEach((opt, i) => {
    const btn = document.createElement('button');
    btn.className = 'option-btn';
    btn.textContent = opt.text;
    btn.addEventListener('click', () => handleAnswer(btn, opt, ch, shuffled));
    optionsGrid.appendChild(btn);
  });

  document.getElementById('answer-section').style.display = '';
  document.getElementById('explanation-section').style.display = 'none';

  startChallengeTimer();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function handleAnswer(clickedBtn, selectedOpt, challenge, allOptions) {
  const buttons = document.querySelectorAll('.option-btn');
  buttons.forEach(b => b.classList.add('disabled'));

  const isCorrect = selectedOpt.correct;

  if (isCorrect) {
    clickedBtn.classList.add('correct');
    STATE.streak++;
    if (STATE.streak > STATE.bestStreak) STATE.bestStreak = STATE.streak;
    sessionCorrect++;
  } else {
    clickedBtn.classList.add('incorrect');
    STATE.streak = 0;
    buttons.forEach(b => {
      const optText = b.textContent;
      const matchingOpt = allOptions.find(o => o.text === optText);
      if (matchingOpt && matchingOpt.correct) {
        b.classList.add('reveal-correct');
      }
    });
  }

  sessionTotal++;
  STATE.totalAnswered++;
  if (isCorrect) STATE.totalCorrect++;

  if (!STATE.categoryStats[challenge.category]) {
    STATE.categoryStats[challenge.category] = { correct: 0, total: 0 };
  }
  STATE.categoryStats[challenge.category].total++;
  if (isCorrect) STATE.categoryStats[challenge.category].correct++;

  if (!STATE.languageStats[challenge.language]) {
    STATE.languageStats[challenge.language] = { correct: 0, total: 0 };
  }
  STATE.languageStats[challenge.language].total++;
  if (isCorrect) STATE.languageStats[challenge.language].correct++;

  STATE.completed[challenge.id] = isCorrect;

  const baseXP = 100;
  const diffMultiplier = challenge.difficulty;
  const streakBonus = isCorrect ? Math.min(STATE.streak * 0.1, 1.0) : 0;
  const xpEarned = isCorrect ? Math.round(baseXP * diffMultiplier * (1 + streakBonus)) : 0;

  STATE.xp += xpEarned;
  sessionXP += xpEarned;

  checkBadges();
  saveState(STATE);

  if (challenge.vulnerableLine) {
    document.getElementById('vuln-indicator').style.display = '';
    document.getElementById('vuln-line-num').textContent = challenge.vulnerableLine;
  }

  const answerTime = stopChallengeTimer();
  showExplanation(isCorrect, xpEarned, challenge, answerTime);
}

function showExplanation(isCorrect, xpEarned, challenge, answerTime) {
  const section = document.getElementById('explanation-section');
  section.style.display = '';

  const banner = document.getElementById('result-banner');
  banner.className = `result-banner ${isCorrect ? 'correct' : 'incorrect'}`;

  document.getElementById('result-icon').innerHTML = isCorrect ? '&#10004;' : '&#10008;';
  const timeStr = answerTime ? getTimeBadge(answerTime) : '';
  document.getElementById('result-text').innerHTML = (isCorrect ? 'Correct!' : 'Not quite') + ' ' + timeStr;
  document.getElementById('result-xp').textContent = xpEarned > 0 ? `+${xpEarned} XP` : '';

  let explanationHtml = challenge.explanation;

  if (challenge.inputTrace) {
    explanationHtml += `<div class="input-trace"><strong>Input trace:</strong> ${challenge.inputTrace}</div>`;
  }

  if (challenge.trap) {
    explanationHtml += `<div class="the-trap"><strong>The trap:</strong> ${challenge.trap}</div>`;
  }

  document.getElementById('explanation-text').innerHTML = explanationHtml;

  const fixEl = document.getElementById('fix-code');
  if (challenge.fix) {
    fixEl.innerHTML = highlightCode(challenge.fix, challenge.language);
    fixEl.parentElement.parentElement.style.display = '';
  } else {
    fixEl.parentElement.parentElement.style.display = 'none';
  }

  const impactBlock = document.getElementById('impact-block');
  const impactText = document.getElementById('impact-text');
  if (challenge.impact) {
    impactBlock.style.display = '';
    impactText.innerHTML = challenge.impact;
  } else {
    impactBlock.style.display = 'none';
  }

  const preventionBlock = document.getElementById('prevention-block');
  const preventionText = document.getElementById('prevention-text');
  if (challenge.prevention) {
    preventionBlock.style.display = '';
    preventionText.innerHTML = challenge.prevention;
  } else {
    preventionBlock.style.display = 'none';
  }

  document.getElementById('total-xp').textContent = STATE.xp;
  document.getElementById('current-level').textContent = getLevel(STATE.xp).name;
  document.getElementById('best-streak').textContent = STATE.bestStreak;
  const accuracy = STATE.totalAnswered > 0
    ? Math.round((STATE.totalCorrect / STATE.totalAnswered) * 100) + '%'
    : '--%';
  document.getElementById('overall-accuracy').textContent = accuracy;

  section.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function nextChallenge() {
  currentChallengeIndex++;
  renderChallenge();
}

function endSession() {
  const challenges = sessionChallenges;

  STATE.dayResults[currentDay] = {
    correct: sessionCorrect,
    total: sessionTotal,
    xp: sessionXP,
    time: Date.now() - sessionStartTime,
  };

  const elapsed = Date.now() - sessionStartTime;
  if (elapsed < 15 * 60 * 1000 && sessionTotal >= 5) {
    if (!STATE.badges.includes('speed-demon')) {
      STATE.badges.push('speed-demon');
      newBadgesThisSession.push('speed-demon');
    }
  }

  checkBadges();
  saveState(STATE);

  const pct = sessionTotal > 0 ? Math.round((sessionCorrect / sessionTotal) * 100) : 0;
  const stars = pct >= 95 ? 3 : pct >= 70 ? 2 : pct >= 40 ? 1 : 0;

  document.getElementById('complete-day').textContent =
    `Day ${currentDay}: ${DAY_META.find(m => m.day === currentDay).title}`;
  document.getElementById('complete-correct').textContent = `${sessionCorrect}/${sessionTotal}`;
  document.getElementById('complete-xp').textContent = `+${sessionXP} XP`;
  document.getElementById('complete-accuracy').textContent = pct + '%';
  document.getElementById('complete-stars').textContent = starsToString(stars);

  if (newBadgesThisSession.length > 0) {
    document.getElementById('new-badges').style.display = '';
    const list = document.getElementById('new-badges-list');
    list.innerHTML = newBadgesThisSession.map(id => {
      const def = BADGE_DEFS.find(b => b.id === id);
      return `<div class="badge-card earned"><span class="badge-icon">${def.icon}</span><span class="badge-name">${def.name}</span></div>`;
    }).join('');
  } else {
    document.getElementById('new-badges').style.display = 'none';
  }

  showView('view-complete');
}

/* ===== NAVIGATION ===== */

function showView(id) {
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  window.scrollTo(0, 0);

  if (id === 'view-dashboard') renderDashboard();
}

/* ===== INIT ===== */

document.getElementById('back-btn').addEventListener('click', () => showView('view-dashboard'));
document.getElementById('next-btn').addEventListener('click', nextChallenge);
document.getElementById('ch-timer-toggle').addEventListener('click', toggleChallengeTimer);
document.getElementById('complete-back-btn').addEventListener('click', () => showView('view-dashboard'));
document.getElementById('reset-btn').addEventListener('click', () => {
  if (confirm('Reset all progress? This cannot be undone.')) {
    localStorage.removeItem('secreview-state');
    STATE = loadState();
    renderDashboard();
  }
});

document.getElementById('export-btn').addEventListener('click', () => {
  const data = {
    version: 1,
    exportedAt: new Date().toISOString(),
    stage1: localStorage.getItem('secreview-state'),
    stage2: localStorage.getItem('secreview-stage2-state'),
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'secreview-progress-' + new Date().toISOString().slice(0, 10) + '.json';
  a.click();
  URL.revokeObjectURL(a.href);
});

document.getElementById('import-btn').addEventListener('click', () => {
  document.getElementById('import-file').click();
});

document.getElementById('import-file').addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const data = JSON.parse(reader.result);
      if (!data.stage1 && !data.stage2) {
        alert('Invalid backup file — no progress data found.');
        return;
      }
      if (!confirm('Restore progress from backup? This will replace your current progress.')) return;
      if (data.stage1) localStorage.setItem('secreview-state', data.stage1);
      if (data.stage2) localStorage.setItem('secreview-stage2-state', data.stage2);
      STATE = loadState();
      if (typeof S2 !== 'undefined' && S2.loadState) S2.state = S2.loadState();
      renderDashboard();
      if (typeof S2 !== 'undefined' && S2.renderDashboard) S2.renderDashboard();
      alert('Progress restored successfully!');
    } catch (err) {
      alert('Could not read backup file: ' + err.message);
    }
  };
  reader.readAsText(file);
  e.target.value = '';
});

renderDashboard();