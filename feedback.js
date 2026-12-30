const CATEGORY_ADVICE = {
  'sql-injection': 'Look for string concatenation or format strings near database queries. Safe code uses parameterized queries or ORM methods exclusively.',
  'idor': 'Check if the resource ID comes from the URL/request vs. the authenticated session. The key question: who chose this ID?',
  'xss': 'Trace user input to output. Look for unescaped rendering in templates, innerHTML assignments, and document.write calls.',
  'path-traversal': 'Check filename/path sanitization. Single-pass replace of ../ is insufficient. Look for path.join without path.resolve or realpath checks.',
  'authentication': 'Check token validation, session management, and password comparison. Look for timing attacks (== vs constant-time compare).',
  'authorization': 'Verify every endpoint checks permissions. Look for missing middleware, unchecked roles, and policy objects defined but never called.',
  'ssrf': 'Check URL validation thoroughly: schemes (file://), IP representations, DNS rebinding, and authority section (@). Allowlists must cover all bypass vectors.',
  'deserialization': 'Never deserialize untrusted data with pickle, yaml.load, or Java ObjectInputStream. Check if the serialized data source is user-controllable.',
  'mass-assignment': 'Check which fields are permitted in strong params (Rails) or serializer fields (Django). Compare permitted fields to sensitive model columns.',
  'cryptography': 'Check for weak algorithms (MD5, SHA1 for security), hardcoded keys, missing salt, and incorrect mode of operation.',
  'information-disclosure': 'Check error messages, stack traces in responses, verbose logging, and serializer output for sensitive fields.',
  'business-logic': 'Think about the intended business flow. Can steps be skipped, repeated, or reordered? Are numeric values (prices, quantities) validated?',
};

const Feedback = {
  SPEED_TARGETS: { 1: 60, 2: 90, 3: 120, 4: 180, 5: 300 },

  _esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  },

  _prettyCategory(cat) {
    return String(cat).split('-').map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
  },

  // Flatten Stage 1 day results into a list of attempts:
  // { category, language, difficulty, correct, timeSec }
  _stage1Attempts() {
    const out = [];
    if (typeof STATE === 'undefined' || !STATE || !Array.isArray(STATE.dayResults)) return out;
    STATE.dayResults.forEach(day => {
      if (!day) return;
      const list = Array.isArray(day) ? day
        : (day.results || day.challenges || day.answers || []);
      if (!Array.isArray(list)) return;
      list.forEach(r => {
        if (!r) return;
        const c = r.challenge || {};
        const correct = r.correct !== undefined ? !!r.correct
          : (r.isCorrect !== undefined ? !!r.isCorrect : !!r.verdictCorrect);
        let t = r.timeSec !== undefined ? r.timeSec
          : (r.time !== undefined ? r.time
            : (r.timeMs !== undefined ? r.timeMs / 1000 : (r.elapsed !== undefined ? r.elapsed : null)));
        out.push({
          category: r.category || c.category,
          language: r.language || c.language,
          difficulty: r.difficulty || c.difficulty || day.difficulty,
          correct,
          timeSec: typeof t === 'number' ? t : null,
        });
      });
    });
    return out;
  },

  _s2() {
    if (typeof S2 === 'undefined' || !S2 || !S2.state) return null;
    return S2.state;
  },

  _exerciseEntries() {
    const s = this._s2();
    if (!s || !s.exerciseScores) return [];
    return Object.keys(s.exerciseScores).map(k => ({ key: k, v: s.exerciseScores[k] })).filter(e => e.v);
  },

  _scenarioEntries() {
    const s = this._s2();
    if (!s || !s.scenarioScores) return [];
    return Object.keys(s.scenarioScores).map(k => ({ key: k, v: s.scenarioScores[k] })).filter(e => e.v);
  },

  _requiredCount(v) {
    if (Array.isArray(v.requiredFiles)) return v.requiredFiles.length;
    if (typeof v.requiredFiles === 'number') return v.requiredFiles;
    if (typeof v.requiredCount === 'number') return v.requiredCount;
    return null;
  },

  _filesVisited(v) {
    if (typeof v.filesVisited === 'number') return v.filesVisited;
    if (Array.isArray(v.filesVisited)) return v.filesVisited.length;
    if (Array.isArray(v.filesRead)) return v.filesRead.length;
    return null;
  },

  _conditionRate(v) {
    if (typeof v.matchedConditions === 'number' && v.totalConditions > 0) return v.matchedConditions / v.totalConditions;
    if (typeof v.conditionScore === 'number') return v.conditionScore;
    return null;
  },

  _verdictCorrect(v) {
    if (v.verdictCorrect !== undefined) return !!v.verdictCorrect;
    if (typeof v.verdictXP === 'number') return v.verdictXP > 0;
    return null;
  },

  _buildInsights() {
    const insights = [];
    const attempts = this._stage1Attempts();

    // 1. Weakness pattern
    const cats = {};
    attempts.forEach(a => {
      if (!a.category) return;
      const c = cats[a.category] || (cats[a.category] = { n: 0, ok: 0 });
      c.n++; if (a.correct) c.ok++;
    });
    let worstCat = null;
    Object.keys(cats).forEach(k => {
      if (cats[k].n < 3) return;
      const acc = cats[k].ok / cats[k].n;
      if (!worstCat || acc < worstCat.acc) worstCat = { name: k, acc, n: cats[k].n };
    });
    if (worstCat && worstCat.acc < 1) {
      const advice = CATEGORY_ADVICE[worstCat.name] || 'Review the explanations for missed challenges in this category and look for the common pattern.';
      insights.push({
        score: worstCat.acc,
        icon: '🎯',
        title: `Focus Area: ${this._prettyCategory(worstCat.name)}`,
        message: `You got ${Math.round(worstCat.acc * 100)}% right in this category (${worstCat.n} attempts). ${advice}`,
      });
    }

    // 2. Language gap
    const langs = {};
    attempts.forEach(a => {
      const l = a.language && String(a.language).toLowerCase();
      if (!l || !['python', 'ruby', 'javascript'].includes(l)) return;
      const c = langs[l] || (langs[l] = { n: 0, ok: 0 });
      c.n++; if (a.correct) c.ok++;
    });
    const langKeys = Object.keys(langs).filter(k => langs[k].n >= 5);
    if (langKeys.length >= 2) {
      const accs = langKeys.map(k => ({ k, acc: langs[k].ok / langs[k].n }));
      const avg = accs.reduce((s, a) => s + a.acc, 0) / accs.length;
      const low = accs.reduce((m, a) => (a.acc < m.acc ? a : m), accs[0]);
      if (avg - low.acc > 0.15) {
        insights.push({
          score: low.acc,
          icon: '💻',
          title: `Language Gap: ${low.k.charAt(0).toUpperCase() + low.k.slice(1)}`,
          message: `Your accuracy in ${low.k} is ${Math.round(low.acc * 100)}%, versus ${Math.round(avg * 100)}% across languages. Practice reading idiomatic ${low.k} code: learn its common unsafe APIs and the framework defaults that protect (or fail to protect) you.`,
        });
      }
    }

    // 3. Speed feedback
    const times = {};
    attempts.forEach(a => {
      if (a.timeSec == null || !a.difficulty) return;
      const c = times[a.difficulty] || (times[a.difficulty] = { n: 0, sum: 0 });
      c.n++; c.sum += a.timeSec;
    });
    let slow = null;
    Object.keys(times).forEach(k => {
      const target = this.SPEED_TARGETS[k];
      if (!target || times[k].n === 0) return;
      const avg = times[k].sum / times[k].n;
      const ratio = avg / target;
      if (ratio > 1.5 && (!slow || ratio > slow.ratio)) slow = { level: k, avg, target, ratio };
    });
    if (slow) {
      insights.push({
        score: 0.5,
        icon: '⏱️',
        title: `Speed: Difficulty ${slow.level}`,
        message: `You average ${Math.round(slow.avg)}s on difficulty ${slow.level} challenges; the target is ${slow.target}s. Scan for the sink first (query, file open, render call), then trace backwards to the input instead of reading top to bottom.`,
      });
    }

    // 4. Navigation efficiency
    const ratios = [];
    this._exerciseEntries().forEach(e => {
      const req = this._requiredCount(e.v);
      const vis = this._filesVisited(e.v);
      if (req && vis != null) ratios.push(vis / req);
    });
    if (ratios.length) {
      const avg = ratios.reduce((s, r) => s + r, 0) / ratios.length;
      if (avg > 2.0) {
        insights.push({
          score: 0.4,
          icon: '🗂️',
          title: 'Navigation Efficiency',
          message: `You open about ${avg.toFixed(1)}x more files than the investigation needs. Start from the dependency manifest, then follow the request path (route, handler, sink) and stop when you can answer each condition.`,
        });
      }
    }

    // 5. Condition building
    const rates = [];
    this._scenarioEntries().forEach(e => {
      const r = this._conditionRate(e.v);
      if (r != null) rates.push(r);
    });
    if (rates.length) {
      const avg = rates.reduce((s, r) => s + r, 0) / rates.length;
      if (avg < 0.7) {
        insights.push({
          score: avg,
          icon: '🔍',
          title: 'Condition Assessment',
          message: `You match ${Math.round(avg * 100)}% of the expert conditions. For each condition, ask: what must be true for an attacker to succeed, and which file proves or disproves it? Look for mitigations (middleware, config) as well as the vulnerable code.`,
        });
      }
    }

    insights.sort((a, b) => a.score - b.score);
    return insights.slice(0, 4);
  },

  renderCoachNotes(containerEl) {
    if (!containerEl) return;
    const insights = this._buildInsights();
    const cards = insights.length ? insights : [{
      icon: '📋',
      title: 'Coach\'s Notes',
      message: 'Complete some challenges to see personalized coaching notes.',
    }];
    containerEl.innerHTML = cards.map(i => `
      <div class="coach-card">
        <div class="coach-icon">${i.icon}</div>
        <div class="coach-body">
          <div class="coach-title">${this._esc(i.title)}</div>
          <div class="coach-message">${this._esc(i.message)}</div>
        </div>
      </div>`).join('');
  },

  _growthPoints() {
    const pts = [];
    const natKey = (a, b) => String(a.key).localeCompare(String(b.key), undefined, { numeric: true });
    this._exerciseEntries().sort(natKey).forEach(e => {
      const req = this._requiredCount(e.v);
      const vis = this._filesVisited(e.v);
      pts.push({
        nav: req && vis != null ? req / Math.max(vis, req) : null,
        cond: null,
        verdict: this._verdictCorrect(e.v),
      });
    });
    this._scenarioEntries().sort(natKey).forEach(e => {
      pts.push({
        nav: null,
        cond: this._conditionRate(e.v),
        verdict: this._verdictCorrect(e.v),
      });
    });
    return pts;
  },

  renderGrowthReport(containerEl) {
    if (!containerEl) return;
    const pts = this._growthPoints();
    const hasData = pts.some(p => p.nav != null || p.cond != null || p.verdict != null);
    if (!hasData) {
      containerEl.innerHTML = '<div class="growth-empty">Complete exercises and scenarios to see your growth chart.</div>';
      return;
    }

    const W = 300, H = 200;
    const pad = { l: 40, b: 30, t: 10, r: 10 };
    const pw = W - pad.l - pad.r, ph = H - pad.t - pad.b;
    const n = pts.length;
    const xAt = i => pad.l + (n === 1 ? pw / 2 : (i / (n - 1)) * pw);
    const yAt = v => pad.t + ph - v * ph;

    let svg = `<svg class="growth-chart" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Growth chart">`;
    [0, 25, 50, 75, 100].forEach(v => {
      const y = yAt(v / 100);
      svg += `<line x1="${pad.l}" y1="${y}" x2="${W - pad.r}" y2="${y}" stroke="#30363d" stroke-width="1"/>`;
      svg += `<text x="${pad.l - 6}" y="${y + 3}" text-anchor="end" font-size="9" fill="#8b949e">${v}</text>`;
    });
    const step = Math.max(1, Math.ceil(n / 8));
    for (let i = 0; i < n; i++) {
      if (i % step !== 0 && i !== n - 1) continue;
      svg += `<text x="${xAt(i)}" y="${H - pad.b + 14}" text-anchor="middle" font-size="9" fill="#8b949e">${i + 1}</text>`;
    }

    const series = [
      { key: 'nav', color: 'var(--accent, #58a6ff)' },
      { key: 'cond', color: '#f0883e' },
      { key: 'verdict', color: '#3fb950' },
    ];
    series.forEach(s => {
      const coords = [];
      pts.forEach((p, i) => {
        let v = p[s.key];
        if (v == null) return;
        if (typeof v === 'boolean') v = v ? 1 : 0;
        coords.push([xAt(i), yAt(Math.max(0, Math.min(1, v)))]);
      });
      if (coords.length >= 4) {
        svg += `<polyline points="${coords.map(c => c[0].toFixed(1) + ',' + c[1].toFixed(1)).join(' ')}" fill="none" stroke="${s.color}" stroke-width="1.5" opacity="0.7"/>`;
      }
      coords.forEach(c => {
        svg += `<circle cx="${c[0].toFixed(1)}" cy="${c[1].toFixed(1)}" r="4" fill="${s.color}"/>`;
      });
    });
    svg += '</svg>';

    const dot = c => `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${c};margin-right:4px;"></span>`;
    const legend = `<div class="growth-legend" style="display:flex;gap:12px;font-size:11px;margin-top:6px;">
      <span>${dot('var(--accent, #58a6ff)')}Navigation</span>
      <span>${dot('#f0883e')}Conditions</span>
      <span>${dot('#3fb950')}Verdict</span>
    </div>`;
    containerEl.innerHTML = svg + legend;
  },
};
