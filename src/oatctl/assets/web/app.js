(() => {
  'use strict';

  const body = document.body;
  if (!body) return;

  // ---- Instant Light/Dark Theme Toggle (background cookie persist) ----
  document.addEventListener('submit', (e) => {
    const form = e.target.closest('form.js-theme-form');
    if (!form) return;
    e.preventDefault();
    const dark = document.documentElement.classList.toggle('dark');
    document.querySelectorAll('form.js-theme-form svg use').forEach((u) => {
      u.setAttribute('href', dark ? '#sun-icon' : '#moon-icon');
    });
    fetch('/theme', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'oat-web',
      },
      body: 'next=' + encodeURIComponent(location.pathname + location.search),
      credentials: 'same-origin',
    }).catch(() => {});
  });

  // ---- Monitor Page: Independent Card Window & Chart Window, 0ms Cache, 5s Live Poll ----
  if (body.dataset.page === 'monitor') {
    let cardRange = body.dataset.range || '15m';
    let chartRange = body.dataset.chart || cardRange;
    let paused = body.dataset.paused === '1';
    let engine = body.dataset.engine || '';
    let switching = false;

    let cardsCtrl = null;
    let chartCtrl = null;
    let pollCtrl = null;
    let cardsSeq = 0;
    let chartSeq = 0;
    let pollTimer = null;

    // Independent warm caches so switching card window or chart window is 0ms and never touches the other
    const cardsCache = Object.create(null);
    const chartsCache = Object.create(null);

    const cardsEl = document.getElementById('monitor-cards');
    const chartEl = document.getElementById('monitor-chart');
    const hostEl = document.getElementById('monitor-host');
    const stampEl = document.getElementById('stamp-text');
    const badgeEl = document.getElementById('state-badge');
    const titleEl = document.getElementById('hero-title');
    const metaEl = document.getElementById('meta-line');
    const kernelGroupEl = document.getElementById('kernel-group');
    const pauseBtn = document.getElementById('pause-btn');
    const reloadBtn = document.getElementById('reload-btn');
    const noticeEl = document.getElementById('live-notice');
    const alertEl = document.getElementById('live-alert');
    const dialogEl = document.getElementById('js-confirm-dialog');
    const dialogTitle = document.getElementById('js-confirm-title');
    const dialogDesc = document.getElementById('js-confirm-desc');
    const dialogCancel = document.getElementById('js-confirm-cancel');
    const dialogOk = document.getElementById('js-confirm-ok');

    let pendingKernel = null;

    if (cardsEl) cardsCache[cardRange] = cardsEl.innerHTML;
    if (chartEl) chartsCache[chartRange] = chartEl.innerHTML;

    function buildURL(cRange, gRange, isPaused) {
      let u = '/?range=' + encodeURIComponent(cRange) + '&chart=' + encodeURIComponent(gRange);
      if (isPaused) u += '&pause=1';
      return u;
    }

    function syncControls() {
      document.querySelectorAll('a[data-card-range]').forEach((a) => {
        const r = a.dataset.cardRange;
        if (r === cardRange) {
          a.setAttribute('aria-current', 'page');
        } else {
          a.removeAttribute('aria-current');
        }
        a.setAttribute('href', buildURL(r, chartRange, paused));
      });
      document.querySelectorAll('a[data-chart-range]').forEach((a) => {
        const r = a.dataset.chartRange;
        if (r === chartRange) {
          a.setAttribute('aria-current', 'page');
        } else {
          a.removeAttribute('aria-current');
        }
        a.setAttribute('href', buildURL(cardRange, r, paused));
      });
      if (pauseBtn) {
        pauseBtn.textContent = paused ? 'Resume' : 'Pause';
        pauseBtn.setAttribute('title', paused ? 'Resume 5s auto-refresh' : 'Pause auto-refresh');
        pauseBtn.setAttribute('href', buildURL(cardRange, chartRange, !paused));
      }
      if (reloadBtn) {
        reloadBtn.setAttribute('href', buildURL(cardRange, chartRange, paused));
      }
    }

    function setAlert(el, msg) {
      if (!el) return;
      if (msg) {
        el.textContent = msg;
        el.hidden = false;
      } else {
        el.textContent = '';
        el.hidden = true;
      }
    }

    function parseChartPoints(svg) {
      const ptsNode = svg.querySelector('.svg-pts');
      if (ptsNode && ptsNode.dataset.pts) {
        try {
          const raw = JSON.parse(ptsNode.dataset.pts);
          if (Array.isArray(raw)) {
            return raw.map((row) => ({
              x: Number(row[0]) || 0,
              yd: Number(row[1]) || 0,
              yu: Number(row[2]) || 0,
              t: String(row[3] || ''),
              d: String(row[4] || ''),
              u: String(row[5] || ''),
            }));
          }
        } catch {}
      }
      const hits = Array.from(svg.querySelectorAll('circle.svg-hit'));
      return hits.map((el) => ({
        x: parseFloat(el.dataset.x || '0'),
        yd: parseFloat(el.dataset.yd || '0'),
        yu: parseFloat(el.dataset.yu || '0'),
        t: el.dataset.t || '',
        d: el.dataset.d || '',
        u: el.dataset.u || '',
      }));
    }

    function bindChartHover(container) {
      if (!container) return;
      const plot = container.querySelector('.plot-svg');
      if (!plot) return;
      const svg = plot.querySelector('svg.chart-svg');
      const tip = plot.querySelector('.chart-tip');
      if (!svg || !tip) return;
      const pts = parseChartPoints(svg);
      if (!pts.length) return;
      const cursor = svg.querySelector('.svg-cursor');
      const focusDown = svg.querySelector('.svg-focus-down');
      const focusUp = svg.querySelector('.svg-focus-up');

      function hide() {
        tip.hidden = true;
        if (cursor) cursor.setAttribute('hidden', '');
        if (focusDown) focusDown.setAttribute('hidden', '');
        if (focusUp) focusUp.setAttribute('hidden', '');
      }

      plot.addEventListener('pointermove', (ev) => {
        const rect = svg.getBoundingClientRect();
        if (!rect.width) return;
        const vx = ((ev.clientX - rect.left) / rect.width) * 760;
        let best = pts[0];
        let bestDist = Math.abs(pts[0].x - vx);
        for (let i = 1; i < pts.length; i++) {
          const d = Math.abs(pts[i].x - vx);
          if (d < bestDist) {
            bestDist = d;
            best = pts[i];
          }
        }
        if (bestDist > 48) {
          hide();
          return;
        }
        if (cursor) {
          cursor.setAttribute('x1', best.x.toFixed(1));
          cursor.setAttribute('x2', best.x.toFixed(1));
          cursor.removeAttribute('hidden');
        }
        if (focusDown) {
          focusDown.setAttribute('cx', best.x.toFixed(1));
          focusDown.setAttribute('cy', best.yd.toFixed(1));
          focusDown.removeAttribute('hidden');
        }
        if (focusUp) {
          focusUp.setAttribute('cx', best.x.toFixed(1));
          focusUp.setAttribute('cy', best.yu.toFixed(1));
          focusUp.removeAttribute('hidden');
        }
        tip.replaceChildren();
        const tm = document.createElement('div');
        tm.className = 'tip-time';
        tm.textContent = best.t;
        const rDown = document.createElement('div');
        rDown.className = 'tip-row';
        const lDown = document.createElement('span');
        lDown.className = 'tip-down';
        lDown.textContent = '↓ Download';
        const vDown = document.createElement('strong');
        vDown.textContent = best.d;
        rDown.append(lDown, vDown);
        const rUp = document.createElement('div');
        rUp.className = 'tip-row';
        const lUp = document.createElement('span');
        lUp.className = 'tip-up';
        lUp.textContent = '↑ Upload';
        const vUp = document.createElement('strong');
        vUp.textContent = best.u;
        rUp.append(lUp, vUp);
        tip.append(tm, rDown, rUp);
        tip.hidden = false;

        const px = (best.x / 760) * rect.width;
        const tipW = tip.offsetWidth || 160;
        let left = px + 14;
        if (left + tipW > rect.width - 6) {
          left = Math.max(6, px - tipW - 14);
        }
        tip.style.left = left.toFixed(0) + 'px';
      });

      plot.addEventListener('pointerleave', hide);
    }

    function updateHeader(data) {
      if (!data) return;
      if (data.title) document.title = data.title;
      if (stampEl && data.stampText) stampEl.textContent = data.stampText;
      if (badgeEl && data.stateLabel) {
        badgeEl.textContent = data.stateLabel;
        badgeEl.className = 'badge ' + (data.stateOK ? 'ok' : 'bad');
      }
      if (titleEl && data.hostName) {
        titleEl.replaceChildren();
        const sHost = document.createElement('span');
        sHost.textContent = data.hostName;
        titleEl.appendChild(sHost);
        if (data.engine) {
          const sSep = document.createElement('span');
          sSep.className = 'title-sep';
          sSep.textContent = '/';
          const sEng = document.createElement('span');
          sEng.className = 'title-kernel';
          sEng.textContent = data.engine;
          titleEl.append(sSep, sEng);
        }
      }
      if (metaEl && Array.isArray(data.metaParts)) {
        metaEl.replaceChildren();
        data.metaParts.forEach((part, idx) => {
          if (idx > 0) metaEl.appendChild(document.createElement('i'));
          metaEl.appendChild(document.createTextNode(part));
        });
      }
      if (kernelGroupEl && data.kernelsHtml && !switching) {
        kernelGroupEl.innerHTML = data.kernelsHtml;
      }
      if (data.engine) {
        engine = data.engine;
        body.dataset.engine = engine;
      }
      if (typeof data.errMsg === 'string') {
        setAlert(alertEl, data.errMsg);
      }
    }

    function paintCards(html) {
      if (!cardsEl || !html) return;
      cardsEl.innerHTML = html;
      syncControls();
    }

    function paintChart(html) {
      if (!chartEl || !html) return;
      chartEl.innerHTML = html;
      bindChartHover(chartEl);
      syncControls();
    }

    async function fetchCardsOnly(targetRange, showDim) {
      if (!cardsEl) return null;
      if (cardsCtrl) cardsCtrl.abort();
      const ctrl = new AbortController();
      cardsCtrl = ctrl;
      const mySeq = ++cardsSeq;
      if (showDim) {
        cardsEl.classList.add('is-switching');
        if (reloadBtn) reloadBtn.setAttribute('aria-busy', 'true');
      }
      try {
        const res = await fetch(
          '/partial/monitor?part=cards&range=' + encodeURIComponent(targetRange) + '&chart=' + encodeURIComponent(chartRange),
          {
            headers: { 'X-Requested-With': 'oat-web' },
            credentials: 'same-origin',
            signal: ctrl.signal,
          }
        );
        if (res.status === 401) {
          location.href = '/login';
          return null;
        }
        if (!res.ok) return null;
        const data = await res.json();
        if (ctrl.signal.aborted) return null;
        if (data.cardsHtml) cardsCache[targetRange] = data.cardsHtml;
        if (mySeq !== cardsSeq || targetRange !== cardRange) return data;
        paintCards(data.cardsHtml);
        updateHeader(data);
        return data;
      } catch (err) {
        if (err && err.name === 'AbortError') return null;
        return null;
      } finally {
        if (cardsCtrl === ctrl) cardsCtrl = null;
        if (showDim && mySeq === cardsSeq) {
          cardsEl.classList.remove('is-switching');
          if (reloadBtn) reloadBtn.removeAttribute('aria-busy');
        }
      }
    }

    async function fetchChartOnly(targetChart, showDim) {
      if (!chartEl) return null;
      if (chartCtrl) chartCtrl.abort();
      const ctrl = new AbortController();
      chartCtrl = ctrl;
      const mySeq = ++chartSeq;
      if (showDim) {
        chartEl.classList.add('is-switching');
        if (reloadBtn) reloadBtn.setAttribute('aria-busy', 'true');
      }
      try {
        const res = await fetch(
          '/partial/monitor?part=chart&range=' + encodeURIComponent(cardRange) + '&chart=' + encodeURIComponent(targetChart),
          {
            headers: { 'X-Requested-With': 'oat-web' },
            credentials: 'same-origin',
            signal: ctrl.signal,
          }
        );
        if (res.status === 401) {
          location.href = '/login';
          return null;
        }
        if (!res.ok) return null;
        const data = await res.json();
        if (ctrl.signal.aborted) return null;
        if (data.chartHtml) chartsCache[targetChart] = data.chartHtml;
        if (mySeq !== chartSeq || targetChart !== chartRange) return data;
        paintChart(data.chartHtml);
        if (stampEl && data.stampText) stampEl.textContent = data.stampText;
        return data;
      } catch (err) {
        if (err && err.name === 'AbortError') return null;
        return null;
      } finally {
        if (chartCtrl === ctrl) chartCtrl = null;
        if (showDim && mySeq === chartSeq) {
          chartEl.classList.remove('is-switching');
          if (reloadBtn) reloadBtn.removeAttribute('aria-busy');
        }
      }
    }

    async function refreshAllParts(opts) {
      const priority = Boolean(opts && opts.priority);
      const showBusy = Boolean(opts && opts.showBusy);
      if (!priority && (cardsCtrl || chartCtrl)) return null;
      if (pollCtrl) pollCtrl.abort();
      const ctrl = new AbortController();
      pollCtrl = ctrl;
      const snapCard = cardRange;
      const snapChart = chartRange;
      const cSeq = ++cardsSeq;
      const gSeq = ++chartSeq;
      if (showBusy && reloadBtn) reloadBtn.setAttribute('aria-busy', 'true');
      try {
        const res = await fetch(
          '/partial/monitor?range=' + encodeURIComponent(snapCard) + '&chart=' + encodeURIComponent(snapChart),
          {
            headers: { 'X-Requested-With': 'oat-web' },
            credentials: 'same-origin',
            signal: ctrl.signal,
          }
        );
        if (res.status === 401) {
          location.href = '/login';
          return null;
        }
        if (!res.ok) return null;
        const data = await res.json();
        if (ctrl.signal.aborted) return null;
        if (data.cardsHtml) {
          cardsCache[snapCard] = data.cardsHtml;
          if (cSeq === cardsSeq && snapCard === cardRange) paintCards(data.cardsHtml);
        }
        if (data.chartHtml) {
          chartsCache[snapChart] = data.chartHtml;
          if (gSeq === chartSeq && snapChart === chartRange) paintChart(data.chartHtml);
        }
        if (hostEl && data.hostHtml) hostEl.innerHTML = data.hostHtml;
        updateHeader(data);
        return data;
      } catch (err) {
        if (err && err.name === 'AbortError') return null;
        return null;
      } finally {
        if (pollCtrl === ctrl) pollCtrl = null;
        if (showBusy && reloadBtn) reloadBtn.removeAttribute('aria-busy');
      }
    }

    // Warm all 4 card windows + all 4 chart windows in one compact gzipped request
    async function prefetchAllRanges() {
      try {
        const res = await fetch('/partial/monitor?all=1', {
          headers: { 'X-Requested-With': 'oat-web' },
          credentials: 'same-origin',
        });
        if (!res.ok) return;
        const payload = await res.json();
        if (!payload || !payload.ok) return;
        if (payload.cards) {
          for (const k of Object.keys(payload.cards)) {
            if (payload.cards[k]) cardsCache[k] = payload.cards[k];
          }
        }
        if (payload.charts) {
          for (const k of Object.keys(payload.charts)) {
            if (payload.charts[k]) chartsCache[k] = payload.charts[k];
          }
        }
      } catch {}
    }

    function schedulePoll() {
      if (pollTimer) clearTimeout(pollTimer);
      pollTimer = setTimeout(async () => {
        if (
          !paused &&
          !switching &&
          !document.hidden &&
          !(dialogEl && dialogEl.open) &&
          !document.querySelector('.modal-backdrop')
        ) {
          await refreshAllParts({ priority: false, showBusy: false });
        }
        schedulePoll();
      }, 5000);
    }

    // Click delegation: independent summary cards window vs traffic chart window
    document.addEventListener('click', (e) => {
      const cardLink = e.target.closest('a[data-card-range]');
      if (cardLink) {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
        e.preventDefault();
        const nextRange = cardLink.dataset.cardRange;
        if (!nextRange) return;
        cardRange = nextRange;
        body.dataset.range = cardRange;
        syncControls();
        history.replaceState(null, '', buildURL(cardRange, chartRange, paused));

        if (cardsCache[cardRange]) {
          paintCards(cardsCache[cardRange]);
          fetchCardsOnly(cardRange, false);
        } else {
          fetchCardsOnly(cardRange, true);
        }
        schedulePoll();
        return;
      }

      const chartLink = e.target.closest('a[data-chart-range]');
      if (chartLink) {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
        e.preventDefault();
        const nextChart = chartLink.dataset.chartRange;
        if (!nextChart) return;
        chartRange = nextChart;
        body.dataset.chart = chartRange;
        syncControls();
        history.replaceState(null, '', buildURL(cardRange, chartRange, paused));

        if (chartsCache[chartRange]) {
          paintChart(chartsCache[chartRange]);
          fetchChartOnly(chartRange, false);
        } else {
          fetchChartOnly(chartRange, true);
        }
        schedulePoll();
        return;
      }

      // Admin kernel switch click -> smooth modal confirmation without page reload
      const kernelLink = e.target.closest('#kernel-group a[data-kernel]');
      if (kernelLink && dialogEl && typeof dialogEl.showModal === 'function') {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
        e.preventDefault();
        if (switching) return;
        const target = kernelLink.dataset.kernel;
        if (!target || target === engine) return;
        pendingKernel = target;
        if (dialogTitle) dialogTitle.textContent = 'Switch proxy kernel';
        if (dialogDesc) dialogDesc.textContent = kernelLink.dataset.confirm || 'Active connections will briefly reconnect.';
        if (dialogOk) dialogOk.textContent = 'Switch to ' + target;
        dialogEl.showModal();
      }
    });

    if (pauseBtn) {
      pauseBtn.addEventListener('click', (e) => {
        e.preventDefault();
        paused = !paused;
        body.dataset.paused = paused ? '1' : '0';
        syncControls();
        history.replaceState(null, '', buildURL(cardRange, chartRange, paused));
        if (!paused) {
          refreshAllParts({ priority: true, showBusy: false });
          schedulePoll();
        }
      });
    }

    if (reloadBtn) {
      reloadBtn.addEventListener('click', (e) => {
        e.preventDefault();
        refreshAllParts({ priority: true, showBusy: true });
        schedulePoll();
      });
    }

    if (dialogCancel && dialogEl) {
      dialogCancel.addEventListener('click', () => {
        pendingKernel = null;
        dialogEl.close();
      });
    }

    if (dialogOk && dialogEl) {
      dialogOk.addEventListener('click', async () => {
        const target = pendingKernel;
        pendingKernel = null;
        dialogEl.close();
        if (!target || switching) return;
        switching = true;
        setAlert(alertEl, '');
        setAlert(noticeEl, 'Switching proxy kernel to ' + target + ' ...');
        try {
          const res = await fetch('/api/kernel', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Requested-With': 'oat-web',
            },
            body: JSON.stringify({ kernel: target }),
            credentials: 'same-origin',
          });
          if (res.status === 401) {
            location.href = '/login';
            return;
          }
          const bodyJson = await res.json().catch(() => ({}));
          if (!res.ok || !bodyJson.ok) {
            setAlert(noticeEl, '');
            setAlert(alertEl, bodyJson.error || 'Failed to switch proxy kernel.');
            return;
          }
          for (let i = 0; i < 6; i++) {
            await new Promise((r) => setTimeout(r, 350));
            const snap = await refreshAllParts({ priority: true, showBusy: false });
            if (snap && snap.engine === target) break;
          }
          setAlert(noticeEl, 'Switched proxy kernel to ' + target + '.');
          setTimeout(() => setAlert(noticeEl, ''), 4000);
          prefetchAllRanges();
        } catch {
          setAlert(noticeEl, '');
          setAlert(alertEl, 'Network error while switching kernel.');
        } finally {
          switching = false;
          refreshAllParts({ priority: true, showBusy: false });
          schedulePoll();
        }
      });
    }

    if (chartEl) bindChartHover(chartEl);
    setTimeout(prefetchAllRanges, 100);
    schedulePoll();
  }

  // ---- Connections Page: 5s Partial Auto-Refresh (preserving open flow groups) ----
  if (body.dataset.page === 'connections') {
    const liveEl = document.getElementById('connections-live');
    const countBadge = document.getElementById('conn-count-badge');
    const engEl = document.getElementById('conn-engine');
    const refreshBtn = document.getElementById('conn-refresh-btn');

    if (liveEl) {
      liveEl.addEventListener('click', (e) => {
        if (e.target.closest('.flow-row a')) {
          e.stopPropagation();
        }
      });
    }

    async function refreshConnections() {
      if (!liveEl) return;
      try {
        const res = await fetch('/partial/connections', {
          headers: { 'X-Requested-With': 'oat-web' },
          credentials: 'same-origin',
        });
        if (res.status === 401) {
          location.href = '/login';
          return;
        }
        if (!res.ok) return;
        const data = await res.json();
        if (data.liveHtml) {
          const openGroups = new Set();
          liveEl.querySelectorAll('details.flow-group[open]').forEach((el) => {
            if (el.dataset.flowGroup) openGroups.add(el.dataset.flowGroup);
          });
          liveEl.innerHTML = data.liveHtml;
          if (openGroups.size > 0) {
            liveEl.querySelectorAll('details.flow-group').forEach((el) => {
              if (el.dataset.flowGroup && openGroups.has(el.dataset.flowGroup)) {
                el.open = true;
              }
            });
          }
        }
        if (countBadge && data.connCountText) countBadge.textContent = data.connCountText;
        if (engEl && data.engine) engEl.textContent = data.engine;
      } catch {}
    }

    if (refreshBtn) {
      refreshBtn.addEventListener('click', (e) => {
        e.preventDefault();
        refreshConnections();
      });
    }

    setInterval(() => {
      if (document.hidden || document.querySelector('.modal-backdrop')) return;
      refreshConnections();
    }, 5000);
  }
})();
