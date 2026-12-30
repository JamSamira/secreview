/* ===== SecReview Stage 2 Engine: core components ===== */

const S2_STATE_KEY = 'secreview-stage2-state';

function s2DefaultState() {
  return {
    academyCompleted: {},
    academyScores: {},
    exerciseResults: {},
    scenarioResults: {},
    scenarioScores: {},
    scenariosCompleted: [],
    stage2Badges: [],
    aiLimitedMode: false,
  };
}

function s2Esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

const S2 = {
  state: null,

  /* ---------- State ---------- */
  loadState() {
    const def = s2DefaultState();
    try {
      const raw = localStorage.getItem(S2_STATE_KEY);
      if (raw) return Object.assign(def, JSON.parse(raw));
    } catch (e) { /* corrupt state: fall back to default */ }
    return def;
  },

  saveState() {
    try {
      localStorage.setItem(S2_STATE_KEY, JSON.stringify(S2.state));
    } catch (e) { /* storage unavailable */ }
  },

  isStage2Unlocked() {
    return typeof STATE !== 'undefined' && !!(STATE.dayResults && STATE.dayResults[7]);
  },

  /* ---------- FileTree ---------- */
  FileTree: {
    _visitedFiles: [],

    _icon(language) {
      const map = {
        ruby: '\u{1F48E}', python: '\u{1F40D}', javascript: '⚡',
        yaml: '\u{1F4C4}', json: '\u{1F4CB}', dockerfile: '\u{1F433}',
      };
      return map[language] || '\u{1F4C4}';
    },

    render(containerEl, fileTree, onFileClick) {
      const self = S2.FileTree;
      self._visitedFiles = [];
      containerEl.innerHTML = '';
      const root = document.createElement('div');
      root.className = 'file-tree';

      const build = (nodes, parentPath) => {
        const ul = document.createElement('ul');
        (nodes || []).forEach(node => {
          const li = document.createElement('li');
          const fullPath = parentPath ? parentPath + '/' + node.name : node.name;
          const label = document.createElement('div');

          if (node.type === 'dir') {
            li.className = 'tree-dir expanded';
            label.className = 'tree-label tree-dir-label';
            label.textContent = '\u{1F4C1} ' + node.name;
            label.addEventListener('click', () => li.classList.toggle('expanded'));
            li.appendChild(label);
            const childUl = build(node.children || [], fullPath);
            childUl.className = 'tree-children';
            li.appendChild(childUl);
          } else {
            li.className = 'tree-file';
            label.className = 'tree-label tree-file-label';
            label.dataset.path = fullPath;
            label.textContent = self._icon(node.language) + ' ' + node.name;
            label.addEventListener('click', () => {
              root.querySelectorAll('.tree-active').forEach(el => el.classList.remove('tree-active'));
              label.classList.add('tree-active', 'tree-visited');
              if (!self._visitedFiles.includes(fullPath)) self._visitedFiles.push(fullPath);
              if (typeof onFileClick === 'function') onFileClick(fullPath);
            });
            li.appendChild(label);
          }
          ul.appendChild(li);
        });
        return ul;
      };

      const top = build(fileTree, '');
      top.className = 'tree-root';
      root.appendChild(top);
      containerEl.appendChild(root);
    },

    getVisitedFiles() {
      return S2.FileTree._visitedFiles.slice();
    },
  },

  /* ---------- CodeViewer ---------- */
  CodeViewer: {
    show(containerEl, filePath, content, language) {
      const header = containerEl.querySelector('.code-viewer-header');
      const code = containerEl.querySelector('code');
      if (header) header.textContent = filePath;
      if (!code) return;
      let html;
      try {
        html = highlightCode(content, language);
      } catch (e) {
        // Unknown language for hljs: fall back to escaped plain text with line numbers
        html = addLineNumbers(s2Esc(content));
      }
      code.innerHTML = html;
      const body = containerEl.querySelector('.code-viewer-body');
      if (body) body.scrollTop = 0;
    },

    clear(containerEl) {
      const header = containerEl.querySelector('.code-viewer-header');
      const code = containerEl.querySelector('code');
      if (header) header.textContent = 'Select a file';
      if (code) code.innerHTML = '';
    },
  },

  /* ---------- Timer ---------- */
  Timer: {
    _startTime: null,
    _interval: null,
    _pausedElapsed: 0,
    _paused: false,
    _timerEl: null,
    _pauseBtnEl: null,

    _tick() {
      const t = S2.Timer;
      if (t._timerEl) t._timerEl.textContent = formatTimer(t.getElapsed());
    },

    _startInterval() {
      const t = S2.Timer;
      if (t._interval) clearInterval(t._interval);
      t._interval = setInterval(() => t._tick(), 1000);
    },

    start(timerEl, pauseBtnEl) {
      const t = S2.Timer;
      if (t._interval) clearInterval(t._interval);
      t._pausedElapsed = 0;
      t._paused = false;
      t._startTime = Date.now();
      t._timerEl = timerEl || null;
      t._pauseBtnEl = pauseBtnEl || null;
      if (t._timerEl) t._timerEl.textContent = '0:00';
      t._startInterval();
      if (t._pauseBtnEl) {
        t._pauseBtnEl.textContent = '⏸';
        t._pauseBtnEl.onclick = () => t.togglePause();
        t._pauseBtnEl.style.display = '';
      }
    },

    togglePause() {
      const t = S2.Timer;
      if (t._startTime === null) return;
      if (!t._paused) {
        t._pausedElapsed += Date.now() - t._startTime;
        if (t._interval) { clearInterval(t._interval); t._interval = null; }
        t._paused = true;
        if (t._pauseBtnEl) t._pauseBtnEl.textContent = '▶';
      } else {
        t._startTime = Date.now();
        t._startInterval();
        t._paused = false;
        if (t._pauseBtnEl) t._pauseBtnEl.textContent = '⏸';
      }
    },

    stop() {
      const t = S2.Timer;
      const total = t.getElapsed();
      if (t._interval) { clearInterval(t._interval); t._interval = null; }
      if (t._pauseBtnEl) t._pauseBtnEl.style.display = 'none';
      t._tick();
      t._startTime = null;
      t._paused = false;
      t._pausedElapsed = 0;
      return total;
    },

    getElapsed() {
      const t = S2.Timer;
      if (t._startTime === null) return t._pausedElapsed;
      if (t._paused) return t._pausedElapsed;
      return t._pausedElapsed + (Date.now() - t._startTime);
    },
  },

  /* ---------- Dashboard ---------- */
  _frameworkLabel(fw) {
    const map = { rails: 'Rails', django: 'Django', express: 'Express', fastapi: 'FastAPI' };
    return map[fw] || (fw ? String(fw) : '');
  },

  _difficultyStr(d) {
    const n = Math.max(0, Math.min(5, Number(d) || 0));
    return '★'.repeat(n) + '☆'.repeat(5 - n);
  },

  _card({ cls, kind, id, label, title, framework, difficulty, stars, completed, placeholder, onClick }) {
    const card = document.createElement('div');
    card.className = cls + (completed ? ' completed' : '') + (placeholder ? ' locked' : '');
    card.dataset.id = id;
    const fwHtml = framework
      ? `<span class="badge-framework ${s2Esc(framework)}">${s2Esc(S2._frameworkLabel(framework))}</span>`
      : '';
    const diffHtml = difficulty ? `<span>Difficulty: ${S2._difficultyStr(difficulty)}</span>` : '';
    const metaHtml = placeholder ? '<span>Coming soon</span>' : fwHtml + diffHtml;
    const starsHtml = completed && stars != null
      ? `<span class="day-stars">${'★'.repeat(stars)}${'☆'.repeat(Math.max(0, 3 - stars))}</span>`
      : '';
    card.innerHTML = `
      <div class="day-number">${s2Esc(label)}</div>
      <div class="day-title">${s2Esc(title)}</div>
      <div class="day-meta">${metaHtml}</div>
      ${starsHtml}
    `;
    if (!placeholder && typeof onClick === 'function') card.addEventListener('click', onClick);
    return card;
  },

  _renderAiBanner(viewId) {
    const view = document.getElementById(viewId);
    if (!view) return;
    const old = view.querySelector('.ai-limited-banner');
    if (old) old.remove();
    if (!S2.state.aiLimitedMode) return;
    const banner = document.createElement('div');
    banner.className = 'ai-limited-banner';
    banner.textContent = '⚠️ Interview Mode: AI tools restricted. You may reference documentation but not use AI assistants for analysis.';
    const header = view.querySelector('.investigation-bar');
    if (header) header.insertAdjacentElement('afterend', banner);
    else view.prepend(banner);
  },

  _renderAiToggle() {
    const content = document.getElementById('stage2-content');
    if (!content) return;
    let wrap = document.getElementById('ai-toggle-wrap');
    if (!wrap) {
      wrap = document.createElement('div');
      wrap.id = 'ai-toggle-wrap';
      wrap.style.cssText = 'margin-top:20px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;';
      wrap.innerHTML = `
        <div class="ai-toggle" id="ai-limited-toggle" role="switch" tabindex="0" aria-label="Interview Mode: AI-Limited"></div>
        <div><strong>Interview Mode: AI-Limited</strong>
          <p class="toggle-desc" style="margin:0;font-size:0.8rem;opacity:0.8;">Restricts AI assistance during exercises — simulates interview conditions</p></div>`;
      content.insertBefore(wrap, content.firstChild);
      const toggle = wrap.querySelector('#ai-limited-toggle');
      const flip = () => {
        S2.state.aiLimitedMode = !S2.state.aiLimitedMode;
        S2.saveState();
        toggle.classList.toggle('on', S2.state.aiLimitedMode);
        toggle.setAttribute('aria-checked', String(S2.state.aiLimitedMode));
      };
      toggle.addEventListener('click', flip);
      toggle.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } });
    }
    const t = wrap.querySelector('#ai-limited-toggle');
    t.classList.toggle('on', !!S2.state.aiLimitedMode);
    t.setAttribute('aria-checked', String(!!S2.state.aiLimitedMode));
  },

  renderDashboard() {
    const overlay = document.getElementById('stage2-locked-overlay');
    const content = document.getElementById('stage2-content');
    if (!overlay || !content) return;
    if (!S2.state) S2.state = S2.loadState();

    if (!S2.isStage2Unlocked()) {
      overlay.style.display = '';
      content.style.display = 'none';
      return;
    }
    overlay.style.display = 'none';
    content.style.display = '';
    S2._renderAiToggle();

    // Academy
    const academyGrid = document.getElementById('academy-grid');
    if (academyGrid) {
      academyGrid.innerHTML = '';
      const lessons = [
        { fw: 'rails', title: 'Rails Repo Structure' },
        { fw: 'django', title: 'Django Repo Structure' },
        { fw: 'express', title: 'Express Repo Structure' },
      ];
      lessons.forEach(l => {
        const done = !!S2.state.academyCompleted[l.fw];
        const score = S2.state.academyScores[l.fw];
        const card = S2._card({
          cls: 'day-card academy-card', id: l.fw, label: 'Academy', title: l.title,
          framework: l.fw, completed: done,
          onClick: () => { if (typeof S2.startAcademyLesson === 'function') S2.startAcademyLesson(l.fw); },
        });
        if (done && score) {
          const meta = card.querySelector('.day-meta');
          if (meta) meta.insertAdjacentHTML('beforeend', `<span>${score.correct}/${score.total}</span>`);
        }
        academyGrid.appendChild(card);
      });
    }

    // Exercises
    const exGrid = document.getElementById('exercises-grid');
    if (exGrid) {
      exGrid.innerHTML = '';
      const list = (typeof EXERCISES !== 'undefined' && Array.isArray(EXERCISES)) ? EXERCISES : null;
      for (let i = 1; i <= 8; i++) {
        const ex = list ? list.find(e => e.id === i) : null;
        const res = S2.state.exerciseResults[i];
        exGrid.appendChild(S2._card({
          cls: 'day-card exercise-card', id: i, label: 'Exercise ' + i,
          title: ex ? ex.title : 'Coming soon',
          framework: ex ? ex.framework : null,
          difficulty: ex ? ex.difficulty : null,
          stars: res ? res.stars : null,
          completed: !!res,
          placeholder: !ex,
          onClick: () => { if (typeof S2.startExercise === 'function') S2.startExercise(i); },
        }));
      }
    }

    // Scenarios
    const scGrid = document.getElementById('scenarios-grid');
    if (scGrid) {
      scGrid.innerHTML = '';
      const list = (typeof SCENARIOS !== 'undefined' && Array.isArray(SCENARIOS)) ? SCENARIOS : null;
      for (let i = 1; i <= 5; i++) {
        const sc = list ? list.find(s => s.id === i) : null;
        const res = S2.state.scenarioResults[i];
        scGrid.appendChild(S2._card({
          cls: 'day-card exercise-card scenario-card', id: i, label: 'Scenario ' + i,
          title: sc ? sc.title : 'Coming soon',
          framework: sc ? sc.framework : null,
          difficulty: sc ? sc.difficulty : null,
          stars: res ? (res.stars != null ? res.stars : null) : null,
          completed: !!res,
          placeholder: !sc,
          onClick: () => { if (typeof S2.startScenario === 'function') S2.startScenario(i); },
        }));
      }
    }

    const guideBtn = document.getElementById('guide-btn');
    if (guideBtn) guideBtn.style.display = '';
  },

  /* ---------- Exercise flow ---------- */
  _currentExercise: null,
  _exerciseFilesRead: [],
  _exerciseFilesOrder: [],
  _exerciseTimeMs: 0,
  _exerciseVerdict: null,

  _exerciseEls() {
    const $ = id => document.getElementById(id);
    return {
      briefing: $('exercise-briefing'), briefingCard: $('exercise-briefing-card'),
      questionBanner: $('exercise-question-banner'),
      layout: $('exercise-layout'), tree: $('exercise-tree'), code: $('exercise-code'),
      notes: $('exercise-notes'), notepad: $('exercise-notepad'),
      verdict: $('exercise-verdict'), debrief: $('exercise-debrief'),
      title: $('exercise-title'), fileCount: $('exercise-file-count'),
      timer: $('exercise-timer'), timerToggle: $('exercise-timer-toggle'),
    };
  },

  startExercise(id) {
    const list = (typeof EXERCISES !== 'undefined' && Array.isArray(EXERCISES)) ? EXERCISES : [];
    const exercise = list.find(e => e.id === id);
    if (!exercise) return;
    if (!S2.state) S2.state = S2.loadState();

    S2._currentExercise = exercise;
    S2._exerciseFilesRead = [];
    S2._exerciseFilesOrder = [];
    S2._exerciseTimeMs = 0;
    S2._exerciseVerdict = null;
    S2.Timer.stop();

    S2.showView('view-exercise');
    const els = S2._exerciseEls();
    els.title.textContent = exercise.title;
    els.fileCount.textContent = '0 files read';
    els.timer.textContent = '0:00';
    if (els.timerToggle) els.timerToggle.style.display = 'none';
    if (els.notepad) els.notepad.value = '';

    S2._renderAiBanner('view-exercise');

    els.layout.style.display = 'none';
    els.questionBanner.style.display = 'none';
    els.questionBanner.innerHTML = '';
    els.verdict.style.display = 'none';
    els.verdict.innerHTML = '';
    els.debrief.style.display = 'none';
    els.debrief.innerHTML = '';
    const oldBtn = document.getElementById('exercise-submit-verdict-btn');
    if (oldBtn) oldBtn.remove();

    els.briefingCard.innerHTML = `
      <div class="briefing-meta">
        <span class="badge-framework ${s2Esc(exercise.framework)}">${s2Esc(S2._frameworkLabel(exercise.framework))}</span>
        <span class="briefing-difficulty">${S2._difficultyStr(exercise.difficulty)}</span>
      </div>
      <h2 class="briefing-title">${s2Esc(exercise.title)}</h2>
      <div class="briefing-text">${exercise.briefing || ''}</div>
      <button class="btn btn-primary" id="exercise-begin-btn">Begin Investigation</button>
    `;
    els.briefing.style.display = '';
    document.getElementById('exercise-begin-btn').addEventListener('click', () => S2._startExerciseInvestigation());
  },

  _startExerciseInvestigation() {
    const exercise = S2._currentExercise;
    if (!exercise) return;
    const els = S2._exerciseEls();

    els.briefing.style.display = 'none';

    els.questionBanner.innerHTML = `
      <div class="qb-header" id="exercise-qb-toggle"><span>${s2Esc(exercise.title)}</span><span class="qb-hint">Toggle question</span></div>
      <div class="qb-body">${exercise.briefing || ''}</div>
    `;
    els.questionBanner.style.display = '';
    els.questionBanner.classList.remove('collapsed');
    document.getElementById('exercise-qb-toggle').addEventListener('click', () => els.questionBanner.classList.toggle('collapsed'));

    els.layout.style.display = '';

    S2.Timer.start(els.timer, els.timerToggle);

    const onFileClick = filePath => {
      const file = exercise.files && exercise.files[filePath];
      if (!file) return;
      S2.CodeViewer.show(els.code, filePath, file.content, file.language);
      const visited = S2.FileTree.getVisitedFiles();
      S2._exerciseFilesRead = visited;
      if (!S2._exerciseFilesOrder.includes(filePath)) S2._exerciseFilesOrder.push(filePath);
      els.fileCount.textContent = visited.length + ' files read';
    };

    S2.FileTree.render(els.tree, exercise.fileTree || [], onFileClick);
    S2.CodeViewer.clear(els.code);
    els.fileCount.textContent = '0 files read';

    let btn = document.getElementById('exercise-submit-verdict-btn');
    if (btn) btn.remove();
    btn = document.createElement('button');
    btn.id = 'exercise-submit-verdict-btn';
    btn.className = 'btn btn-primary';
    btn.style.cssText = 'margin:12px;width:calc(100% - 24px);flex-shrink:0;';
    btn.textContent = 'Submit Verdict';
    btn.addEventListener('click', () => S2._showExerciseVerdict());
    els.notes.appendChild(btn);
  },

  _showExerciseVerdict() {
    const els = S2._exerciseEls();
    // Stop the timer now; the time is recorded with the result on submit.
    S2._exerciseTimeMs = S2.Timer.stop();
    els.layout.style.display = 'none';
    els.questionBanner.style.display = 'none';
    els.verdict.style.display = '';
    els.verdict.innerHTML = `
      <div class="verdict-form">
        <h3>Your Verdict</h3>
        <div class="verdict-options">
          <button class="verdict-option" data-verdict="Vulnerable">\u{1F534} Vulnerable</button>
          <button class="verdict-option" data-verdict="Not Vulnerable">\u{1F7E2} Not Vulnerable</button>
          <button class="verdict-option" data-verdict="Insufficient Evidence">\u{1F7E1} Insufficient Evidence</button>
        </div>
        <textarea class="verdict-justification" placeholder="Justify your verdict in 2-3 sentences..."></textarea>
        <button class="btn btn-primary" id="verdict-submit-btn">Submit Verdict</button>
      </div>
    `;
    const opts = els.verdict.querySelectorAll('.verdict-option');
    opts.forEach(opt => opt.addEventListener('click', () => {
      opts.forEach(o => o.classList.remove('selected'));
      opt.classList.add('selected');
    }));
    document.getElementById('verdict-submit-btn').addEventListener('click', () => S2._submitExerciseVerdict());
  },

  _submitExerciseVerdict() {
    const exercise = S2._currentExercise;
    if (!exercise) return;
    const els = S2._exerciseEls();
    const selected = els.verdict.querySelector('.verdict-option.selected');
    if (!selected) {
      els.verdict.querySelector('.verdict-options').style.outline = '2px solid #ef4444';
      return;
    }
    const userVerdict = selected.dataset.verdict;
    const justEl = els.verdict.querySelector('.verdict-justification');
    S2._exerciseJustification = justEl ? justEl.value : '';
    S2._exerciseVerdict = userVerdict;
    const timeMs = S2._exerciseTimeMs;
    const isCorrect = userVerdict === exercise.expertVerdict;

    els.verdict.style.display = 'none';
    els.debrief.style.display = '';
    S2._renderExerciseDebrief(isCorrect, userVerdict, timeMs);
  },

  _renderExerciseDebrief(isCorrect, userVerdict, timeMs) {
    const exercise = S2._currentExercise;
    const els = S2._exerciseEls();
    const ea = exercise.expertAnalysis || {};
    const filesRead = S2._exerciseFilesOrder.slice();
    const readSet = new Set(filesRead);
    const optimal = exercise.optimalOrder || [];
    const optimalSet = new Set(optimal);

    const bannerHtml = isCorrect
      ? '<div class="result-banner correct" style="background:rgba(34,197,94,0.15);border:1px solid #22c55e;padding:12px 16px;border-radius:8px;margin-bottom:16px;"><span class="result-icon">✓</span> <span class="result-text">Correct! Your verdict matches the expert.</span></div>'
      : `<div class="result-banner incorrect" style="background:rgba(239,68,68,0.15);border:1px solid #ef4444;padding:12px 16px;border-radius:8px;margin-bottom:16px;"><span class="result-icon">✗</span> <span class="result-text">Not quite. The expert verdict was: ${s2Esc(exercise.expertVerdict)}</span></div>`;

    const rows = optimal.map((p, i) => (readSet.has(p)
      ? `<tr class="path-hit"><td>✓ ${s2Esc(p)}</td><td>${i + 1}. ${s2Esc(p)}</td></tr>`
      : `<tr class="path-miss"><td>—</td><td>${i + 1}. ${s2Esc(p)}</td></tr>`)).join('');
    const extras = filesRead.filter(p => !optimalSet.has(p));
    const extraHtml = extras.length
      ? `<div class="path-extra">Also read: ${extras.map(s2Esc).join(', ')}</div>` : '';

    const aiHtml = S2.state.aiLimitedMode
      ? `<div class="debrief-block"><h4>What questions did you want to ask the AI but couldn't?</h4>
         <textarea class="ai-limited-questions verdict-justification" id="ai-limited-questions"></textarea></div>`
      : '';

    els.debrief.innerHTML = `
      ${bannerHtml}
      <div class="self-assessment" id="exercise-self-assessment">
        <h4>Did your reasoning match the expert's analysis?</h4>
        <div class="self-rating-options">
          <button class="btn btn-ghost self-rating-btn" data-rating="yes">Yes, exactly</button>
          <button class="btn btn-ghost self-rating-btn" data-rating="mostly">Mostly, with gaps</button>
          <button class="btn btn-ghost self-rating-btn" data-rating="no">No, different reasoning</button>
        </div>
      </div>
      <div id="exercise-xp-earned" style="display:none"></div>
      <div id="exercise-debrief-rest" style="display:none">
        <div class="debrief-block">
          <h4>Expert Analysis</h4>
          <div class="debrief-highlight" style="padding:12px 16px;border-left:3px solid #6366f1;background:rgba(99,102,241,0.1);border-radius:4px;">${ea.summary || ''}</div>
        </div>
        <div class="debrief-block"><h4>Vulnerability Details</h4><div>${ea.vulnDetails || ''}</div></div>
        ${exercise.hasVuln && ea.exploitability ? `<div class="debrief-block"><h4>Exploitability</h4><div>${ea.exploitability}</div></div>` : ''}
        <div class="debrief-block">
          <h4>Path Comparison</h4>
          <table class="path-comparison">
            <thead><tr><th>Your Path</th><th>Optimal Path</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
          ${extraHtml}
        </div>
        <div class="debrief-block"><h4>Optimal Path Explained</h4><div>${ea.optimalPath || ''}</div></div>
        ${aiHtml}
        <div class="debrief-nav">
          <button class="btn btn-ghost" id="exercise-debrief-dashboard">Back to Dashboard</button>
          <button class="btn btn-primary" id="exercise-debrief-next">Next Exercise →</button>
        </div>
      </div>
    `;

    const goDashboard = () => {
      S2.showView('view-dashboard');
      if (typeof renderDashboard === 'function') renderDashboard();
    };
    document.getElementById('exercise-debrief-dashboard').addEventListener('click', goDashboard);
    document.getElementById('exercise-debrief-next').addEventListener('click', () => {
      const list = (typeof EXERCISES !== 'undefined' && Array.isArray(EXERCISES)) ? EXERCISES : [];
      const next = list.filter(e => e.id > exercise.id).sort((a, b) => a.id - b.id)[0];
      if (next) S2.startExercise(next.id);
      else goDashboard();
    });

    const ratingBtns = els.debrief.querySelectorAll('.self-rating-btn');
    ratingBtns.forEach(btn => btn.addEventListener('click', () => {
      ratingBtns.forEach(b => { b.disabled = true; });
      btn.classList.add('selected');
      const selfRating = btn.dataset.rating;

      // Scoring
      const baseXP = 200 * exercise.difficulty;
      const verdictCorrect = userVerdict === exercise.expertVerdict;
      const selfRatingValue = selfRating === 'yes' ? 1.0 : selfRating === 'mostly' ? 0.5 : 0.0;
      const required = exercise.requiredFiles || [];
      const filesReadList = S2.FileTree.getVisitedFiles();
      const efficient = filesReadList.length <= required.length + 1;
      const xp = verdictCorrect ? Math.round(baseXP * (1 + selfRatingValue * 0.5)) : 0;
      const speedBonus = timeMs < 15 * 60 * 1000 ? Math.round(baseXP * 0.25) : 0;
      const efficiencyBonus = efficient ? Math.round(baseXP * 0.25) : 0;
      const totalXP = xp + speedBonus + efficiencyBonus;

      let stars = 0;
      if (verdictCorrect) {
        stars = 1;
        if (selfRatingValue >= 0.5) stars = 2;
        if (selfRatingValue >= 0.5 && efficient) stars = 3;
      }

      const aiQ = document.getElementById('ai-limited-questions');
      S2.state.exerciseResults[exercise.id] = {
        verdict: userVerdict,
        selfRating,
        filesRead: filesReadList.length,
        filesReadOrder: filesReadList,
        timeMs,
        xp: totalXP,
        stars,
      };
      if (!S2.state.exerciseScores) S2.state.exerciseScores = {};
      S2.state.exerciseScores[exercise.id] = {
        verdictCorrect,
        filesVisited: filesReadList.length,
        requiredFiles: required.length,
        timeMs,
        xp: totalXP,
      };
      S2.saveState();

      if (typeof STATE !== 'undefined') {
        STATE.xp = (STATE.xp || 0) + totalXP;
        if (typeof saveState === 'function') saveState(STATE);
      }

      const xpEl = document.getElementById('exercise-xp-earned');
      xpEl.innerHTML = `
        <div class="result-xp" style="font-size:1.4rem;font-weight:700;">+${totalXP} XP</div>
        <div class="xp-breakdown" style="font-size:0.85rem;color:var(--text-muted);">
          Base ${xp} + Speed bonus ${speedBonus} + Efficiency bonus ${efficiencyBonus}
          &middot; ${'★'.repeat(stars)}${'☆'.repeat(3 - stars)}
        </div>`;
      xpEl.style.cssText = 'display:block;opacity:0;transition:opacity 0.6s;margin:12px 0;';
      requestAnimationFrame(() => { xpEl.style.opacity = '1'; });
      document.getElementById('exercise-debrief-rest').style.display = '';
      if (aiQ) aiQ.addEventListener('input', () => {
        S2.state.exerciseResults[exercise.id].aiQuestions = aiQ.value;
        S2.saveState();
      });
    }));
  },

  /* ---------- Academy ---------- */
  startAcademyLesson(framework) {
    const lessons = (typeof ACADEMY_LESSONS !== 'undefined') ? ACADEMY_LESSONS : [];
    const lesson = lessons.find(l => l.framework === framework);
    if (!lesson) return;
    if (!S2.state) S2.state = S2.loadState();
    S2._currentLesson = lesson;
    S2.showView('view-academy');
    document.getElementById('academy-title').textContent = lesson.title;

    const tabsEl = document.getElementById('academy-tabs');
    tabsEl.innerHTML = '';
    const tabs = [
      { label: 'Directory Structure', render: S2._renderAcademyDirTree },
      { label: 'Request Flow', render: S2._renderAcademyFlow },
      { label: 'Quiz', render: S2._renderAcademyQuiz },
    ];
    const select = (idx) => {
      tabsEl.querySelectorAll('.academy-tab').forEach((b, i) => b.classList.toggle('active', i === idx));
      tabs[idx].render(lesson);
    };
    tabs.forEach((t, idx) => {
      const btn = document.createElement('button');
      btn.className = 'academy-tab';
      btn.textContent = t.label;
      btn.addEventListener('click', () => select(idx));
      tabsEl.appendChild(btn);
    });
    select(0);
  },

  _academyHighlight(code, language) {
    try {
      if (typeof hljs !== 'undefined' && language && hljs.getLanguage(language)) {
        return hljs.highlight(code, { language }).value;
      }
    } catch (e) { /* fall through to escaped text */ }
    return s2Esc(code);
  },

  _renderAcademyDirTree(lesson) {
    const content = document.getElementById('academy-tab-content');
    content.innerHTML = '';
    const wrap = document.createElement('div');
    wrap.className = 'dir-tree-interactive';
    const treeBox = document.createElement('div');
    treeBox.className = 'file-tree';
    const panel = document.createElement('div');
    panel.className = 'dir-annotation';
    panel.innerHTML = '<em>Click any file or folder to see what it does and what to look for when reviewing it.</em>';

    const show = (node, path, label) => {
      treeBox.querySelectorAll('.tree-active').forEach(el => el.classList.remove('tree-active'));
      label.classList.add('tree-active');
      let html = `<h4 style="margin:0 0 6px;color:var(--text-primary);">${s2Esc(path)}</h4>`;
      html += `<div>${s2Esc(node.annotation || 'No annotation.')}</div>`;
      if (node.securityNote) {
        html += `<div class="dir-security-note"><strong>Security note:</strong> ${s2Esc(node.securityNote)}</div>`;
      }
      panel.innerHTML = html;
    };

    const build = (nodes, parentPath) => {
      const ul = document.createElement('ul');
      (nodes || []).forEach(node => {
        const li = document.createElement('li');
        const path = parentPath ? parentPath + '/' + node.name : node.name;
        const label = document.createElement('div');
        if (node.type === 'dir') {
          li.className = 'tree-dir expanded';
          label.className = 'tree-label tree-dir-label';
          label.textContent = '\u{1F4C1} ' + node.name;
          label.addEventListener('click', () => {
            li.classList.toggle('expanded');
            show(node, path, label);
          });
          li.appendChild(label);
          const childUl = build(node.children, path);
          childUl.className = 'tree-children';
          li.appendChild(childUl);
        } else {
          li.className = 'tree-file';
          label.className = 'tree-label tree-file-label';
          label.textContent = S2.FileTree._icon(node.language) + ' ' + node.name;
          label.addEventListener('click', () => show(node, path, label));
          li.appendChild(label);
        }
        ul.appendChild(li);
      });
      return ul;
    };
    const top = build(lesson.dirTree, '');
    top.className = 'tree-root';
    treeBox.appendChild(top);
    wrap.appendChild(treeBox);
    wrap.appendChild(panel);
    content.appendChild(wrap);
  },

  _renderAcademyFlow(lesson) {
    const content = document.getElementById('academy-tab-content');
    const steps = lesson.requestFlow.steps;
    content.innerHTML = `<p>Follow a request: <code>${s2Esc(lesson.requestFlow.request)}</code></p>`;
    const list = document.createElement('div');
    content.appendChild(list);
    let revealed = 0;

    const nextBtn = document.createElement('button');
    nextBtn.className = 'btn btn-primary';
    nextBtn.style.marginTop = '12px';

    const stepEls = steps.map((s, i) => {
      const el = document.createElement('div');
      el.className = 'flow-step';
      el.style.display = 'none';
      el.innerHTML = `
        <div><strong>${i + 1}. ${s2Esc(s.label)}</strong>
          <span style="font-family:var(--font-mono);font-size:0.8rem;color:var(--text-muted);margin-left:8px;">${s2Esc(s.file)}</span></div>
        <div class="flow-detail" style="display:none;">
          <div class="flow-code">${S2._academyHighlight(s.code, lesson.language)}</div>
          <div style="margin-top:8px;">${s2Esc(s.explanation)}</div>
        </div>`;
      el.addEventListener('click', () => {
        const d = el.querySelector('.flow-detail');
        const open = d.style.display !== 'none';
        d.style.display = open ? 'none' : '';
        el.classList.toggle('active', !open);
      });
      const arrow = document.createElement('div');
      arrow.className = 'flow-arrow';
      arrow.style.display = 'none';
      if (i < steps.length - 1) list.appendChild(el), list.appendChild(arrow);
      else list.appendChild(el);
      el._arrow = arrow;
      return el;
    });

    const reveal = () => {
      if (revealed >= steps.length) return;
      const el = stepEls[revealed];
      el.style.display = '';
      const d = el.querySelector('.flow-detail');
      d.style.display = '';
      stepEls.forEach(e => e.classList.remove('active'));
      el.classList.add('active');
      if (revealed > 0) stepEls[revealed - 1]._arrow.style.display = '';
      revealed++;
      nextBtn.textContent = revealed >= steps.length ? 'All steps shown' : 'Next Step';
      nextBtn.disabled = revealed >= steps.length;
    };
    nextBtn.addEventListener('click', reveal);
    content.appendChild(nextBtn);
    nextBtn.textContent = 'Start: first step';
    reveal();
  },

  _academyFilePaths(nodes, parentPath, out) {
    (nodes || []).forEach(n => {
      const p = parentPath ? parentPath + '/' + n.name : n.name;
      if (n.type === 'dir') S2._academyFilePaths(n.children, p, out);
      else out.push(p);
    });
    return out;
  },

  _academyScoreAnswer(q, selected) {
    const correct = q.correctFiles;
    const hits = selected.filter(f => correct.includes(f));
    const ratio = hits.length / correct.length;
    // displacement among correctly chosen files: user order vs optimal order
    const optimal = q.optimalOrder.filter(f => hits.includes(f));
    let disp = 0;
    hits.forEach((f, i) => { disp += Math.abs(i - optimal.indexOf(f)); });
    const n = hits.length;
    const maxDisp = Math.floor((n * n) / 2);
    const norm = maxDisp > 0 ? disp / maxDisp : 0;
    const wrong = selected.length - hits.length;
    const score = ratio * (1 - norm) * (wrong > 0 ? correct.length / (correct.length + wrong) : 1);
    return { score, hits: hits.length, wrong, norm };
  },

  _renderAcademyQuiz(lesson) {
    const content = document.getElementById('academy-tab-content');
    const files = S2._academyFilePaths(lesson.dirTree, '', []);
    const fw = lesson.framework;
    const extraMap = {
      rails: (typeof RAILS_NEW_QUIZ !== 'undefined') ? RAILS_NEW_QUIZ : [],
      django: (typeof DJANGO_NEW_QUIZ !== 'undefined') ? DJANGO_NEW_QUIZ : [],
      express: (typeof EXPRESS_NEW_QUIZ !== 'undefined') ? EXPRESS_NEW_QUIZ : [],
    };
    const pool = (lesson.quiz || []).concat(extraMap[fw] || []);
    for (let i = pool.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [pool[i], pool[j]] = [pool[j], pool[i]];
    }
    const questions = pool.slice(0, 5);
    const run = { idx: 0, correct: 0 };
    const total = questions.length;

    const renderQuestion = () => {
      const q = questions[run.idx];
      let selected = [];
      let submitted = false;
      content.innerHTML = `
        <div style="color:var(--text-muted);font-size:0.8rem;">Question ${run.idx + 1} of ${total}</div>
        <div class="quiz-question">${s2Esc(q.question)}
          <div style="font-weight:400;font-size:0.8rem;color:var(--text-muted);margin-top:4px;">Click the files you would review, in the order you would open them.</div>
          <div class="quiz-files"></div>
        </div>
        <div id="quiz-feedback"></div>
        <div style="display:flex;gap:8px;margin-top:12px;">
          <button class="btn btn-ghost" id="quiz-reset">Reset</button>
          <button class="btn btn-primary" id="quiz-submit">Submit</button>
          <button class="btn btn-primary" id="quiz-next" style="display:none;"></button>
        </div>`;
      const filesEl = content.querySelector('.quiz-files');
      const btns = {};
      const refresh = () => {
        files.forEach(f => {
          const b = btns[f];
          const pos = selected.indexOf(f);
          b.classList.toggle('selected', pos >= 0);
          b.innerHTML = (pos >= 0 ? `<span class="quiz-order-num">${pos + 1}</span>` : '') + s2Esc(f);
        });
      };
      files.forEach(f => {
        const b = document.createElement('button');
        b.className = 'quiz-file-btn';
        b.addEventListener('click', () => {
          if (submitted) return;
          const pos = selected.indexOf(f);
          if (pos >= 0) selected.splice(pos, 1); else selected.push(f);
          refresh();
        });
        btns[f] = b;
        filesEl.appendChild(b);
      });
      refresh();

      content.querySelector('#quiz-reset').addEventListener('click', () => {
        if (submitted) return;
        selected = [];
        refresh();
      });
      content.querySelector('#quiz-submit').addEventListener('click', () => {
        if (submitted || selected.length === 0) return;
        submitted = true;
        const r = S2._academyScoreAnswer(q, selected);
        const isCorrect = r.score >= 0.7;
        if (isCorrect) run.correct++;
        const pct = Math.round(r.score * 100);
        content.querySelector('#quiz-submit').style.display = 'none';
        content.querySelector('#quiz-reset').style.display = 'none';
        files.forEach(f => {
          if (q.correctFiles.includes(f)) btns[f].style.borderColor = '#22c55e';
          else if (selected.includes(f)) btns[f].style.borderColor = '#ef4444';
        });
        content.querySelector('#quiz-feedback').innerHTML = `
          <div class="result-banner ${isCorrect ? 'correct' : 'incorrect'}" style="padding:12px 16px;border-radius:8px;border:1px solid ${isCorrect ? '#22c55e' : '#ef4444'};background:${isCorrect ? 'rgba(34,197,94,0.15)' : 'rgba(239,68,68,0.15)'};">
            <strong>${isCorrect ? 'Correct' : 'Not quite'}</strong> (${pct}%): ${r.hits}/${q.correctFiles.length} key files, ${r.wrong} extra.
          </div>
          <div style="margin-top:10px;"><strong>Optimal order:</strong> ${q.optimalOrder.map(s2Esc).join(' &rarr; ')}</div>
          <div style="margin-top:6px;">${s2Esc(q.explanation)}</div>`;
        const next = content.querySelector('#quiz-next');
        next.style.display = '';
        next.textContent = run.idx >= total - 1 ? 'Complete' : 'Next Question';
        next.addEventListener('click', () => {
          if (run.idx >= total - 1) finish();
          else { run.idx++; renderQuestion(); }
        });
      });
    };

    const finish = () => {
      const firstTime = !S2.state.academyCompleted[fw];
      const xp = run.correct * 50;
      S2.state.academyScores[fw] = { correct: run.correct, total };
      S2.state.academyCompleted[fw] = true;
      S2.saveState();
      if (firstTime && xp > 0 && typeof STATE !== 'undefined') {
        STATE.xp = (STATE.xp || 0) + xp;
        if (typeof saveState === 'function') saveState(STATE);
      }
      content.innerHTML = `
        <div class="quiz-question" style="text-align:center;">
          <div style="font-size:1.4rem;">${run.correct} / ${total} correct</div>
          <div style="font-weight:700;margin-top:8px;">+${firstTime ? xp : 0} XP</div>
          ${firstTime ? '' : '<div style="font-weight:400;font-size:0.8rem;color:var(--text-muted);">XP is awarded only the first time a lesson is completed.</div>'}
          <div style="margin-top:12px;"><button class="btn btn-primary" id="quiz-retry">Retry Quiz</button></div>
        </div>`;
      content.querySelector('#quiz-retry').addEventListener('click', () => S2._renderAcademyQuiz(lesson));
    };

    renderQuestion();
  },

  /* ---------- Zero-Day scenario flow ---------- */
  _currentScenario: null,
  _scenarioConditions: [],
  _scenarioTimeMs: 0,

  _scenarioEls() {
    const $ = id => document.getElementById(id);
    return {
      title: $('zeroday-title'), fileCount: $('zeroday-file-count'),
      timer: $('zeroday-timer'), timerToggle: $('zeroday-timer-toggle'),
      cve: $('zeroday-cve-panel'), conditions: $('zeroday-conditions'),
      layout: $('zeroday-layout'), tree: $('zeroday-tree'), code: $('zeroday-code'),
      notes: $('zeroday-notes'), verdict: $('zeroday-verdict'), debrief: $('zeroday-debrief'),
    };
  },

  startScenario(id) {
    const list = (typeof SCENARIOS !== 'undefined' && Array.isArray(SCENARIOS)) ? SCENARIOS : [];
    const scenario = list.find(s => s.id === id);
    if (!scenario) return;
    if (!S2.state) S2.state = S2.loadState();

    S2._currentScenario = scenario;
    S2._scenarioConditions = scenario.expertConditions.map(() => null);
    S2._scenarioTimeMs = 0;
    S2.Timer.stop();

    S2.showView('view-zeroday');
    S2._renderAiBanner('view-zeroday');
    const els = S2._scenarioEls();
    els.title.textContent = scenario.title;
    if (els.fileCount) els.fileCount.textContent = '0 files read';
    els.timer.textContent = '0:00';
    if (els.timerToggle) els.timerToggle.style.display = 'none';
    els.conditions.style.display = 'none';
    els.layout.style.display = 'none';
    els.verdict.style.display = 'none';
    els.verdict.innerHTML = '';
    els.debrief.style.display = 'none';
    els.debrief.innerHTML = '';
    els.cve.style.display = '';
    S2._renderCVEBriefing(scenario);
  },

  _severityColor(sev) {
    return { CRITICAL: '#f85149', HIGH: '#f0883e', MEDIUM: '#d29922', LOW: '#3fb950' }[sev] || '#8b949e';
  },

  _cveDetailsHtml(scenario) {
    const cve = scenario.cve;
    const color = S2._severityColor(cve.severity);
    return `
      <div class="cve-detail"><strong>${s2Esc(cve.id)}</strong>
        <span class="severity-badge ${s2Esc(String(cve.severity).toLowerCase())}" style="background:${color};color:#fff;padding:2px 8px;border-radius:10px;font-size:0.75rem;font-weight:700;margin:0 8px;">${s2Esc(cve.severity)}</span>
        CVSS ${s2Esc(cve.cvss)}</div>
      <div class="cve-detail">${cve.description || ''}</div>
      <div class="cve-detail"><strong>Affected package:</strong> <code>${s2Esc(cve.affectedPackage)}</code> (${s2Esc(cve.affectedVersions)})</div>
      <div class="cve-detail"><strong>Exploitation:</strong> ${s2Esc(cve.exploitationDetails)}</div>
    `;
  },

  _renderCVEBriefing(scenario) {
    const els = S2._scenarioEls();
    els.cve.classList.remove('collapsed');
    els.cve.innerHTML = `
      <div class="cve-card">
        <div class="cve-header"><span>Zero-Day Advisory</span>
          <span><span class="badge-framework ${s2Esc(scenario.framework)}">${s2Esc(S2._frameworkLabel(scenario.framework))}</span>
          ${s2Esc(S2._difficultyStr(scenario.difficulty))}</span></div>
        <div class="cve-body">
          <h2 class="briefing-title">${s2Esc(scenario.title)}</h2>
          ${S2._cveDetailsHtml(scenario)}
          <p class="cve-detail">Decide whether this application is actually exploitable. Assess each condition an attacker would need, then submit a verdict.</p>
          <button class="btn btn-primary" id="zeroday-begin-btn">Begin Investigation</button>
        </div>
      </div>
    `;
    document.getElementById('zeroday-begin-btn').addEventListener('click', () => S2._startScenarioInvestigation(scenario));
  },

  _startScenarioInvestigation(scenario) {
    const els = S2._scenarioEls();
    S2._scenarioConditions = scenario.expertConditions.map(() => null);

    // Collapsible CVE summary stays visible during the investigation
    els.cve.innerHTML = `
      <div class="cve-header" id="zeroday-cve-toggle"><span>${s2Esc(scenario.cve.id)} (${s2Esc(scenario.cve.severity)}, CVSS ${s2Esc(scenario.cve.cvss)})</span><span>Toggle details</span></div>
      <div class="cve-body">${S2._cveDetailsHtml(scenario)}</div>
    `;
    els.cve.classList.add('collapsed');
    document.getElementById('zeroday-cve-toggle').addEventListener('click', () => els.cve.classList.toggle('collapsed'));

    els.layout.style.display = '';
    S2.Timer.start(els.timer, els.timerToggle);

    const onFileClick = filePath => {
      const file = scenario.files && scenario.files[filePath];
      if (!file) return;
      S2.CodeViewer.show(els.code, filePath, file.content, file.language);
      if (els.fileCount) els.fileCount.textContent = S2.FileTree.getVisitedFiles().length + ' files read';
    };
    S2.FileTree.render(els.tree, scenario.fileTree || [], onFileClick);
    S2.CodeViewer.clear(els.code);

    // Condition builder replaces the notepad in the right-hand panel
    const total = scenario.expertConditions.length;
    els.notes.innerHTML = `
      <div class="condition-builder" style="margin:0;max-width:none;">
        <h4>Conditions <span id="zeroday-cond-counter" style="font-weight:400;font-size:0.8rem;">0/${total} assessed</span></h4>
        <p style="font-size:0.8rem;opacity:0.8;">What must be true for an attacker to exploit this CVE? Assess each condition.</p>
        <ul class="condition-list" id="zeroday-cond-list"></ul>
        <button class="btn btn-primary" id="zeroday-submit-verdict-btn" style="display:none;width:100%;margin-top:8px;">Submit Verdict</button>
      </div>
    `;
    const list = document.getElementById('zeroday-cond-list');
    const states = [
      { key: 'met', label: 'Met', color: '#3fb950' },
      { key: 'notmet', label: 'Not Met', color: '#f85149' },
      { key: 'unknown', label: 'Unknown', color: '#8b949e' },
    ];
    scenario.expertConditions.forEach((cond, idx) => {
      const li = document.createElement('li');
      li.className = 'condition-item';
      li.style.cssText = 'flex-direction:column;align-items:stretch;';
      li.innerHTML = `<div class="condition-title">${s2Esc(cond.title)}</div>
        <div class="condition-buttons" style="display:flex;gap:6px;margin-top:8px;"></div>`;
      const btnWrap = li.querySelector('.condition-buttons');
      states.forEach(st => {
        const b = document.createElement('button');
        b.className = 'btn btn-ghost condition-btn';
        b.dataset.state = st.key;
        b.textContent = st.label;
        b.addEventListener('click', () => {
          S2._scenarioConditions[idx] = st.key;
          btnWrap.querySelectorAll('.condition-btn').forEach(x => {
            x.classList.remove('selected');
            x.style.background = '';
            x.style.color = '';
          });
          b.classList.add('selected');
          b.style.background = st.color;
          b.style.color = '#fff';
          const done = S2._scenarioConditions.filter(Boolean).length;
          document.getElementById('zeroday-cond-counter').textContent = done + '/' + total + ' assessed';
          document.getElementById('zeroday-submit-verdict-btn').style.display = done === total ? '' : 'none';
        });
        btnWrap.appendChild(b);
      });
      list.appendChild(li);
    });
    document.getElementById('zeroday-submit-verdict-btn').addEventListener('click', () => S2._showScenarioVerdict(scenario));
  },

  _showScenarioVerdict(scenario) {
    const els = S2._scenarioEls();
    S2._scenarioTimeMs = S2.Timer.stop();
    els.layout.style.display = 'none';
    els.cve.style.display = 'none';
    els.verdict.style.display = '';
    els.verdict.innerHTML = `
      <h3>Your Verdict</h3>
      <div class="verdict-options" id="zeroday-verdict-options">
        <button class="verdict-option" data-verdict="Exploitable">\u{1F534} Exploitable</button>
        <button class="verdict-option" data-verdict="Not Exploitable">\u{1F7E2} Not Exploitable</button>
        <button class="verdict-option" data-verdict="Inconclusive">\u{1F7E1} Inconclusive</button>
      </div>
      <h4>Confidence</h4>
      <div class="verdict-options" id="zeroday-confidence-options">
        <button class="verdict-option" data-confidence="HIGH">HIGH</button>
        <button class="verdict-option" data-confidence="MEDIUM">MEDIUM</button>
        <button class="verdict-option" data-confidence="LOW">LOW</button>
      </div>
      <textarea class="verdict-justification" id="zeroday-reasoning" placeholder="Explain your reasoning..."></textarea>
      <button class="btn btn-primary" id="zeroday-verdict-submit-btn">Submit Verdict</button>
    `;
    ['zeroday-verdict-options', 'zeroday-confidence-options'].forEach(gid => {
      const group = document.getElementById(gid);
      const opts = group.querySelectorAll('.verdict-option');
      opts.forEach(opt => opt.addEventListener('click', () => {
        opts.forEach(o => o.classList.remove('selected'));
        opt.classList.add('selected');
        group.style.outline = '';
      }));
    });
    document.getElementById('zeroday-verdict-submit-btn').addEventListener('click', () => {
      const v = document.querySelector('#zeroday-verdict-options .verdict-option.selected');
      const c = document.querySelector('#zeroday-confidence-options .verdict-option.selected');
      if (!v) document.getElementById('zeroday-verdict-options').style.outline = '2px solid #ef4444';
      if (!c) document.getElementById('zeroday-confidence-options').style.outline = '2px solid #ef4444';
      if (!v || !c) return;
      S2._scenarioReasoning = document.getElementById('zeroday-reasoning').value;
      S2._submitScenarioVerdict(scenario, v.dataset.verdict, c.dataset.confidence, S2._scenarioConditions.slice());
    });
  },

  _submitScenarioVerdict(scenario, userVerdict, userConfidence, userConditions) {
    const timeMs = S2._scenarioTimeMs;
    const expert = scenario.expertAnalysis.conditionTable;
    let matchedConditions = 0;
    scenario.expertConditions.forEach((c, i) => {
      const u = userConditions[i];
      if ((u === 'met' && expert[i].met) || (u === 'notmet' && !expert[i].met)) matchedConditions++;
    });
    const conditionXP = Math.round(300 * scenario.difficulty * (matchedConditions / scenario.expertConditions.length));
    const verdictCorrect = userVerdict === scenario.expertVerdict;
    const selfRating = userConfidence === 'HIGH' ? 1.0 : userConfidence === 'MEDIUM' ? 0.7 : 0.4;
    const verdictXP = verdictCorrect ? Math.round(300 * scenario.difficulty * (1 + selfRating * 0.5)) : 0;
    const totalXP = conditionXP + verdictXP;

    let stars = 0;
    if (verdictCorrect) {
      stars = 1;
      if (matchedConditions >= scenario.expertConditions.length - 1) stars = 2;
      if (matchedConditions === scenario.expertConditions.length && userConfidence === scenario.expertConfidence) stars = 3;
    }

    if (!S2.state.scenarioScores) S2.state.scenarioScores = {};
    if (!S2.state.scenariosCompleted) S2.state.scenariosCompleted = [];
    if (!S2.state.scenarioResults) S2.state.scenarioResults = {};
    const prev = S2.state.scenarioScores[scenario.id];
    const prevXP = prev ? prev.totalXP : 0;
    S2.state.scenarioScores[scenario.id] = { conditionXP, verdictXP, totalXP, timeMs, matchedConditions, totalConditions: scenario.expertConditions.length, verdictCorrect };
    if (verdictCorrect && !S2.state.scenariosCompleted.includes(scenario.id)) S2.state.scenariosCompleted.push(scenario.id);
    const prevStars = (S2.state.scenarioResults[scenario.id] || {}).stars || 0;
    S2.state.scenarioResults[scenario.id] = {
      verdict: userVerdict, confidence: userConfidence, conditions: userConditions,
      timeMs, xp: totalXP, stars: Math.max(stars, prevStars),
    };
    S2.saveState();

    // Award only the improvement over a previous attempt
    const gain = Math.max(0, totalXP - prevXP);
    if (gain > 0 && typeof STATE !== 'undefined') {
      STATE.xp = (STATE.xp || 0) + gain;
      if (typeof saveState === 'function') saveState(STATE);
    }

    const els = S2._scenarioEls();
    els.verdict.style.display = 'none';
    els.debrief.style.display = '';
    S2._renderScenarioDebrief(scenario, userVerdict, userConditions, timeMs);
  },

  _renderScenarioDebrief(scenario, userVerdict, userConditions, timeMs) {
    const els = S2._scenarioEls();
    const ea = scenario.expertAnalysis || {};
    const score = (S2.state.scenarioScores || {})[scenario.id] || { conditionXP: 0, verdictXP: 0, totalXP: 0 };
    const verdictCorrect = userVerdict === scenario.expertVerdict;
    const label = k => (k === 'met' ? 'Met' : k === 'notmet' ? 'Not Met' : 'Unknown');
    const mins = Math.floor(timeMs / 60000);
    const secs = String(Math.floor((timeMs % 60000) / 1000)).padStart(2, '0');

    const rows = (ea.conditionTable || []).map((row, i) => {
      const u = userConditions[i];
      const ok = (u === 'met' && row.met) || (u === 'notmet' && !row.met);
      return `<tr class="${ok ? 'path-hit' : 'path-miss'}">
        <td>${s2Esc(row.condition)}</td>
        <td>${s2Esc(label(u))}</td>
        <td>${row.met ? 'Met' : 'Not Met'}</td>
        <td>${ok ? '✓' : '✗'}</td>
        <td>${s2Esc(row.evidence)}</td></tr>`;
    }).join('');

    els.debrief.innerHTML = `
      <div class="result-banner ${verdictCorrect ? 'correct' : 'incorrect'}" style="padding:12px 16px;border-radius:8px;margin-bottom:16px;border:1px solid ${verdictCorrect ? '#22c55e' : '#ef4444'};">
        ${verdictCorrect ? '✓ Correct verdict.' : '✗ Not quite.'}
        You said <strong>${s2Esc(userVerdict)}</strong>; the expert verdict is
        <strong>${s2Esc(scenario.expertVerdict)}</strong> (${s2Esc(scenario.expertConfidence)} confidence).
      </div>
      <div class="debrief-block">
        <h4>Score</h4>
        <ul>
          <li>Condition XP: ${score.conditionXP}</li>
          <li>Verdict XP: ${score.verdictXP}</li>
          <li><strong>Total: ${score.totalXP} XP</strong> (time ${mins}:${secs})</li>
        </ul>
      </div>
      <div class="debrief-block">
        <h4>Condition Comparison</h4>
        <table class="path-comparison">
          <thead><tr><th>Condition</th><th>Your assessment</th><th>Expert</th><th></th><th>Evidence</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <div class="debrief-block"><h4>Expert Analysis</h4>
        <div class="debrief-highlight" style="padding:12px 16px;border-left:3px solid #6366f1;background:rgba(99,102,241,0.1);border-radius:4px;">${ea.summary || ''}</div></div>
      <div class="debrief-block"><h4>Vulnerability Details</h4><div>${ea.vulnDetails || ''}</div></div>
      <div class="debrief-block"><h4>Exploitability</h4><div>${ea.exploitability || ''}</div></div>
      <div class="debrief-block"><h4>Optimal Path</h4><div>${ea.optimalPath || ''}</div></div>
      ${S2.state.aiLimitedMode ? `<div class="reflection-section debrief-block">
        <h4>Reflection</h4>
        <p>What questions did you want to ask the AI but couldn't?</p>
        <textarea class="reflection-input verdict-justification" rows="3" placeholder="Note your gaps here..."></textarea>
      </div>` : ''}
      <div class="debrief-nav">
        <button class="btn btn-ghost" id="zeroday-debrief-dashboard">Back to Dashboard</button>
        <button class="btn btn-primary" id="zeroday-debrief-next">Next Scenario →</button>
      </div>
    `;
    const goDashboard = () => {
      S2.showView('view-dashboard');
      if (typeof renderDashboard === 'function') renderDashboard();
    };
    document.getElementById('zeroday-debrief-dashboard').addEventListener('click', goDashboard);
    document.getElementById('zeroday-debrief-next').addEventListener('click', () => {
      const list = (typeof SCENARIOS !== 'undefined' && Array.isArray(SCENARIOS)) ? SCENARIOS : [];
      const next = list.filter(s => s.id > scenario.id).sort((a, b) => a.id - b.id)[0];
      if (next) S2.startScenario(next.id);
      else goDashboard();
    });
  },

  /* ---------- Navigation ---------- */
  showView(id) {
    showView(id);
  },
};

/* ===== Initialize Stage 2 ===== */
S2.state = S2.loadState();

// Patch app.js renderDashboard (global function declaration) to include Stage 2
const _s2OriginalRenderDashboard = renderDashboard;
renderDashboard = function () {
  _s2OriginalRenderDashboard();
  S2.renderDashboard();
};

// Navigation buttons
document.getElementById('exercise-back-btn')?.addEventListener('click', () => showView('view-dashboard'));
document.getElementById('zeroday-back-btn')?.addEventListener('click', () => showView('view-dashboard'));
document.getElementById('academy-back-btn')?.addEventListener('click', () => showView('view-dashboard'));
document.getElementById('guide-back-btn')?.addEventListener('click', () => showView('view-dashboard'));
document.getElementById('guide-btn')?.addEventListener('click', () => showView('view-guide'));

// Render once now (app.js already rendered before the patch)
S2.renderDashboard();
