/* Smart Pro System 3.0.32 — additive customer UI only.
   Reuses existing Portal state, Guardian state and owner-consent handlers;
   does NOT authorize requests, mutate settings or alter technician PIN access. */
(() => {
  'use strict';
  const init = () => {
    const body = document.body;
    const headerActions = document.querySelector('.sps-header-actions');
    const strip = document.querySelector('.sps-state-strip');
    const portalCard = document.getElementById('portalConnectionCard');
    const adminCard = document.getElementById('sps-customer-admin-access');
    if (!body || !headerActions || !strip || !portalCard || !adminCard) return;
    body.classList.add('sps-customer-v1');

    // Navigation via Home Assistant's parent UI (Ingress); plain link outside it.
    const back = document.createElement('a');
    back.className = 'sps-action sps-back-apps';
    back.textContent = '← Εφαρμογές';
    back.href = '/config/apps/installed';
    back.target = '_top';
    back.setAttribute('aria-label', 'Επιστροφή στις εγκατεστημένες εφαρμογές Home Assistant');
    back.addEventListener('click', (ev) => {
      if (window.parent !== window) {
        try {
          window.parent.postMessage({type:'home-assistant/navigate', path:'/config/apps/installed'}, '*');
          ev.preventDefault();
        } catch (_) { /* fallback is the valid top-level link */ }
      }
    });
    headerActions.prepend(back);

    // The existing admin consent card is moved, not reimplemented. Its listeners,
    // exact confirmation, server-side authority and no-retry behavior remain.
    const adminButton = document.createElement('button');
    adminButton.type = 'button';
    adminButton.className = 'sps-action';
    adminButton.textContent = 'Πρόσβαση Smart Pro';
    adminButton.setAttribute('aria-haspopup','dialog');
    adminButton.setAttribute('aria-controls','sps-admin-overlay');
    back.after(adminButton);

    const overlay = document.createElement('div');
    overlay.className = 'sps-admin-overlay';
    overlay.id = 'sps-admin-overlay';
    overlay.setAttribute('role','dialog');
    overlay.setAttribute('aria-modal','true');
    overlay.setAttribute('aria-labelledby','sps-admin-title');
    overlay.setAttribute('aria-hidden','true');
    const dialog = document.createElement('div');
    dialog.className = 'sps-admin-dialog';
    dialog.innerHTML = '<div class="sps-admin-head"><div><span class="sps-eyebrow">Μόνο με την έγκρισή σας</span><h2 id="sps-admin-title">Πρόσβαση Smart Pro</h2><p>Ξεχωριστός λογαριασμός διαχειριστή, μόνο με την έγκρισή σας.</p></div><button type="button" class="sps-modal-close" aria-label="Κλείσιμο">✕</button></div><div class="sps-admin-content"><p class="sps-admin-explainer">Η Smart Pro αποκτά δικό της λογαριασμό διαχειριστή, ώστε να σας εξυπηρετεί χωρίς να χρειάζεται ποτέ τους δικούς σας κωδικούς. Ο προσωπικός σας λογαριασμός δεν αλλάζει.</p><div id="sps-admin-mount"></div></div>';
    overlay.append(dialog);
    body.append(overlay);
    dialog.querySelector('#sps-admin-mount').append(adminCard);
    const modalClose = dialog.querySelector('.sps-modal-close');
    let lastFocus = null;
    function isBusy() {
      const state = adminCard.querySelector('[role="status"]');
      const txt = state ? (state.textContent || '') : '';
      return txt.includes('Έλεγχος έγκρισης και ασφαλής εκτέλεση');
    }
    function closeAdmin() {
      if (isBusy()) return; // Do not obscure an in-flight one-shot action.
      overlay.classList.remove('is-open');
      overlay.setAttribute('aria-hidden','true');
      body.classList.remove('sps-modal-open');
      if (lastFocus && typeof lastFocus.focus === 'function') lastFocus.focus();
    }
    adminButton.addEventListener('click', () => {
      lastFocus = document.activeElement;
      overlay.classList.add('is-open');
      overlay.setAttribute('aria-hidden','false');
      body.classList.add('sps-modal-open');
      modalClose.focus();
    });
    modalClose.addEventListener('click',closeAdmin);
    // 3.0.42 — Popups close only with × or Escape, never with a click outside.
    document.addEventListener('keydown',(e) => {
      if (e.key !== 'Escape' || !overlay.classList.contains('is-open')) return;
      e.preventDefault(); closeAdmin();
    });

    // The status strip already shows identity, package, remaining days and sync.
    // Keep the pairing form only while disconnected, and move Disconnect next
    // to the Portal chip. Pairing, verification and disconnectPortal() stay.
    strip.after(portalCard);
    const disconnectButton = portalCard.querySelector('.portal-disconnect-button');
    const sync = document.createElement('div');
    sync.className = 'sps-sync-mini';
    sync.innerHTML = '<span>Σύνδεση Portal</span><strong id="sps-sync-state" data-tone="muted">Έλεγχος...</strong><small id="sps-sync-time">Αναμονή ενημέρωσης</small>';
    if (disconnectButton) {
      disconnectButton.textContent = 'Αποσύνδεση';
      sync.append(disconnectButton);
    }
    strip.append(sync);
    const badge = document.getElementById('portalConnectionBadge');
    const heartbeat = document.getElementById('portalLastHeartbeat');
    const connectionMessage = document.getElementById('portalConnectionMessage');
    const syncState = sync.querySelector('#sps-sync-state');
    const syncTime = sync.querySelector('#sps-sync-time');
    function paintConnection() {
      const connected = !!badge && badge.classList.contains('connected');
      const checking = !!badge && String(badge.textContent || '').includes('Έλεγχος');
      const error = !!badge && badge.classList.contains('error');
      if (connected) {
        syncState.textContent = '✓ Συνδεδεμένο';
        syncState.dataset.tone = 'good';
      } else if (error) {
        syncState.textContent = 'Χρειάζεται έλεγχος';
        syncState.dataset.tone = 'attention';
      } else {
        syncState.textContent = checking ? 'Έλεγχος...' : 'Δεν έχει συνδεθεί';
        syncState.dataset.tone = 'muted';
      }
      const last = heartbeat ? String(heartbeat.textContent || '').trim() : '';
      syncTime.textContent = connected && last && last !== '--' ? 'Συγχρονισμός: ' + last : 'Στοιχεία από το Portal';
      if (disconnectButton) disconnectButton.hidden = !connected;
      const detail = connectionMessage ? String(connectionMessage.textContent || '').trim() : '';
      const showError = connected && error && !!detail;
      portalCard.classList.toggle('sps-connection-error-only', showError);
      portalCard.hidden = checking || (connected && !showError);
      body.classList.toggle('sps-is-connected',connected);
    }
    paintConnection();
    if (badge) new MutationObserver(paintConnection).observe(badge,{attributes:true,childList:true,characterData:true,subtree:true});
    if (heartbeat) new MutationObserver(paintConnection).observe(heartbeat,{childList:true,characterData:true,subtree:true});
    if (connectionMessage) new MutationObserver(paintConnection).observe(connectionMessage,{attributes:true,childList:true,characterData:true,subtree:true});

    // Keep the original computed Guardian warning as the customer authority.
    // Only surface concrete device/battery/update warnings, not system internals.
    const health = document.querySelector('.sps-health');
    if (health) {
      const title = health.querySelector('.sps-section-heading h2');
      const eyebrow = health.querySelector('.sps-section-heading .sps-eyebrow');
      if (eyebrow) eyebrow.textContent = 'Κατάσταση συστήματος';
      if (title) title.textContent = 'Παρακολούθηση & συμβάντα';
      const alerts = document.createElement('div');
      alerts.className = 'sps-customer-alerts';
      alerts.setAttribute('aria-live','polite');
      const stateMsg = document.getElementById('statusMessage');
      if (stateMsg) stateMsg.after(alerts);
      else health.append(alerts);
      const watch = ['deviceHealth','batteryHealth','updateHealth'].map(id => document.getElementById(id)).filter(Boolean);
      const renderAlerts = () => {
        alerts.replaceChildren();
        for (const node of watch) {
          if (!node.classList.contains('warning') && !node.classList.contains('error')) continue;
          // Only the headline: the collapsible device list (details) is not part of the badge.
          const headline = node.cloneNode(true);
          headline.querySelectorAll('details, ul').forEach((part) => part.remove());
          const label = (headline.textContent || '').replace(/^[●✔✓⚠️\s]+/u,'').replace(/\s+/g,' ').trim();
          if (!label) continue;
          const badge = document.createElement('span');
          badge.textContent = label.length > 110 ? label.slice(0,108)+'…' : label;
          alerts.append(badge);
        }
      };
      for (const node of watch) new MutationObserver(renderAlerts).observe(node,{attributes:true,characterData:true,childList:true,subtree:true});
      renderAlerts();
    }


    // 3.0.37 — The service cards and monitoring stay in the page. Live nodes
    // are not copied. Entitlements, status authors and activity handlers stay.
    const serviceSection = document.querySelector('.sps-services');
    const activitySection = document.getElementById('customerActivityPanel');
    if (serviceSection) {
      const serviceEyebrow = serviceSection.querySelector('.sps-section-heading .sps-eyebrow');
      const serviceTitle = serviceSection.querySelector('.sps-section-heading h2');
      if (serviceEyebrow) serviceEyebrow.textContent = 'Κατάσταση εγκατάστασης';
      if (serviceTitle) serviceTitle.textContent = 'Υπηρεσίες Smart Pro';
    }
    if (activitySection) {
      activitySection.open = true;
      const activitySummary = activitySection.querySelector('summary');
      if (activitySummary) activitySummary.tabIndex = -1;
      activitySection.addEventListener('toggle', () => { activitySection.open = true; });
    }
    body.classList.add('sps-customer-compact');

    // 3.0.42 — One-screen layout. Live nodes are MOVED, never copied, so every
    // existing writer (script.js, admin access, Guardian names) keeps working.
    try {
      const brandText = document.querySelector('.sps-brand > div:last-child');
      const instName = document.getElementById('uiInstallationName');
      const instId = document.getElementById('uiCustomerNameDisplay');
      if (brandText && instName && instId) {
        const ident = document.createElement('div');
        ident.className = 'sps-identity';
        const idChip = document.createElement('strong');
        idChip.className = 'sps-identity-id';
        ident.append(instName, idChip);
        brandText.append(ident);
        const paintId = () => {
          const raw = String(instId.textContent || '').replace(/^[|\s]+/, '').trim();
          idChip.textContent = raw;
          idChip.hidden = raw === '';
        };
        paintId();
        new MutationObserver(paintId).observe(instId, {childList:true, characterData:true, subtree:true});
      }

      // Technician indicator: the existing banner stays the single source of truth.
      const remoteBanner = document.getElementById('remoteBanner');
      if (remoteBanner && headerActions) {
        const tech = document.createElement('span');
        tech.className = 'sps-tech-chip';
        tech.setAttribute('role', 'status');
        tech.innerHTML = '<i aria-hidden="true"></i>Τεχνικός συνδεδεμένος';
        tech.title = 'Ο τεχνικός της Smart Pro εργάζεται αυτή τη στιγμή στην εγκατάσταση.';
        const identLine = document.querySelector('.sps-identity');
        if (identLine) identLine.append(tech); else headerActions.prepend(tech);
        const paintTech = () => { tech.hidden = remoteBanner.style.display !== 'block'; };
        paintTech();
        new MutationObserver(paintTech).observe(remoteBanner, {attributes:true, attributeFilter:['style']});
      }

      // Main area: services left, system right.
      const services = document.querySelector('.sps-services');
      const healthSec = document.querySelector('.sps-health');
      const activity = document.getElementById('customerActivityPanel');
      if (services && healthSec) {
        const grid = document.createElement('div');
        grid.className = 'sps-main-grid';
        services.before(grid);
        grid.append(services, healthSec);
        const sEyebrow = services.querySelector('.sps-section-heading .sps-eyebrow');
        const sTitle = services.querySelector('.sps-section-heading h2');
        if (sEyebrow) sEyebrow.textContent = '';
        if (sTitle) sTitle.textContent = 'Υπηρεσίες';
        const hEyebrow = healthSec.querySelector('.sps-section-heading .sps-eyebrow');
        const hTitle = healthSec.querySelector('.sps-section-heading h2');
        if (hEyebrow) hEyebrow.textContent = '';
        if (hTitle) hTitle.textContent = 'Σύστημα';
      }

      // Services: one line each, details on tap.
      const svgs = {
        'managed-support': '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 14v-2a8 8 0 0 1 16 0v2"/><rect x="3" y="14" width="4" height="6" rx="1.5"/><rect x="17" y="14" width="4" height="6" rx="1.5"/></svg>',
        'tunnel': '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
        'backup': '<svg viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6"/><path d="M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/></svg>',
        'external-url': '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>'
      };
      const names = {
        'managed-support': 'Απομακρυσμένη υποστήριξη',
        'tunnel': 'Ασφαλής σύνδεση',
        'backup': 'Αντίγραφα ασφαλείας',
        'external-url': 'Εξωτερική πρόσβαση'
      };
      document.querySelectorAll('.sps-service-row[data-service]').forEach((row) => {
        const key = row.dataset.service;
        const icon = row.querySelector('.sps-service-icon');
        if (icon && svgs[key]) icon.innerHTML = svgs[key];
        const name = row.querySelector('.sps-service-copy strong');
        if (name && names[key]) name.textContent = names[key];
        row.tabIndex = 0;
        row.setAttribute('role', 'button');
        row.setAttribute('aria-expanded', 'false');
        const toggle = (ev) => {
          if (ev.target && ev.target.closest && ev.target.closest('a')) return;
          const open = !row.classList.contains('is-open');
          row.classList.toggle('is-open', open);
          row.setAttribute('aria-expanded', open ? 'true' : 'false');
        };
        row.addEventListener('click', toggle);
        row.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(ev); } });
      });

      // History: opens in its own window instead of growing the page.
      if (activity && healthSec) {
        const histRow = document.createElement('button');
        histRow.type = 'button';
        histRow.className = 'sps-history-row';
        histRow.innerHTML = '<span>Ιστορικό αιτημάτων και συντήρησης</span><b>Άνοιγμα →</b>';
        healthSec.append(histRow);
        const hOverlay = document.createElement('div');
        hOverlay.className = 'sps-admin-overlay sps-history-overlay';
        hOverlay.setAttribute('role', 'dialog');
        hOverlay.setAttribute('aria-modal', 'true');
        hOverlay.setAttribute('aria-hidden', 'true');
        hOverlay.setAttribute('aria-labelledby', 'sps-history-title');
        const hDialog = document.createElement('div');
        hDialog.className = 'sps-admin-dialog sps-history-dialog';
        hDialog.innerHTML = '<div class="sps-admin-head"><div><h2 id="sps-history-title">Ιστορικό</h2><p>Αιτήματα υποστήριξης και εργασίες συντήρησης.</p></div><button type="button" class="sps-modal-close" aria-label="Κλείσιμο">✕</button></div><div class="sps-admin-content" id="sps-history-mount"></div>';
        hOverlay.append(hDialog);
        body.append(hOverlay);
        hDialog.querySelector('#sps-history-mount').append(activity);
        const empty = document.createElement('p');
        empty.className = 'sps-history-empty';
        empty.textContent = 'Δεν υπάρχουν ακόμη καταγραφές.';
        hDialog.querySelector('#sps-history-mount').append(empty);
        const logsGrid = document.getElementById('logsGrid');
        const paintEmpty = () => { empty.hidden = !!logsGrid && logsGrid.style.display !== 'none'; };
        paintEmpty();
        if (logsGrid) new MutationObserver(paintEmpty).observe(logsGrid, {attributes:true, attributeFilter:['style']});
        const hClose = hDialog.querySelector('.sps-modal-close');
        let hLast = null;
        const closeHist = () => {
          hOverlay.classList.remove('is-open');
          hOverlay.setAttribute('aria-hidden', 'true');
          body.classList.remove('sps-modal-open');
          if (hLast && typeof hLast.focus === 'function') hLast.focus();
        };
        histRow.addEventListener('click', () => {
          hLast = document.activeElement;
          hOverlay.classList.add('is-open');
          hOverlay.setAttribute('aria-hidden', 'false');
          body.classList.add('sps-modal-open');
          hClose.focus();
        });
        hClose.addEventListener('click', closeHist);
        document.addEventListener('keydown', (e) => {
          if (e.key !== 'Escape' || !hOverlay.classList.contains('is-open')) return;
          e.preventDefault(); closeHist();
        });
      }

      // Device-names consent: after the choice only the switch stays; the text opens on demand.
      const namesBox = document.getElementById('guardianNamesBox');
      if (namesBox) {
        const info = document.createElement('button');
        info.type = 'button';
        info.className = 'sps-names-info';
        info.textContent = 'Τι σημαίνει;';
        info.setAttribute('aria-expanded', 'false');
        const sw = document.getElementById('guardianNamesSwitchRow');
        if (sw) sw.after(info); else namesBox.append(info);
        info.addEventListener('click', () => {
          const open = !namesBox.classList.contains('is-info-open');
          namesBox.classList.toggle('is-info-open', open);
          info.setAttribute('aria-expanded', open ? 'true' : 'false');
          info.textContent = open ? 'Λιγότερα' : 'Τι σημαίνει;';
        });
        const choose = document.getElementById('guardianNamesChoose');
        const paintNames = () => { namesBox.classList.toggle('is-chosen', !!choose && choose.hidden); };
        paintNames();
        if (choose) new MutationObserver(paintNames).observe(choose, {attributes:true, attributeFilter:['hidden']});
      }
      // «Πρόσβαση Smart Pro» is a procedure, not a header button: its own row in «Σύστημα»
      // with its state. The row opens the same dialog through the original button.
      if (healthSec) {
        const accessRow = document.createElement('button');
        accessRow.type = 'button';
        accessRow.className = 'sps-access-row';
        accessRow.setAttribute('aria-haspopup', 'dialog');
        accessRow.innerHTML = '<span class="sps-access-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6z"/><path d="M9 12l2 2 4-4"/></svg></span><span class="sps-access-copy"><strong>Πρόσβαση Smart Pro</strong><small>Λογαριασμός διαχειριστή για την υποστήριξη · μόνο με την έγκρισή σας</small></span><span class="sps-access-state" data-tone="muted">Έλεγχος…</span><b>Διαδικασία →</b>';
        const histRowEl = healthSec.querySelector('.sps-history-row');
        if (histRowEl) histRowEl.before(accessRow); else healthSec.append(accessRow);
        adminButton.classList.add('sps-admin-button-moved');
        accessRow.addEventListener('click', () => adminButton.click());
        const accessState = accessRow.querySelector('.sps-access-state');
        const paintAccess = () => {
          // 3.0.47: read the card's own status line — it is correct even while the popup is closed.
          const statusEl = adminCard.querySelector('[role="status"]');
          const st = statusEl ? String(statusEl.textContent || '') : '';
          if (/είναι ενεργή|ενεργοποιήθηκε και τα στοιχεία/.test(st)) { accessState.textContent = 'Ενεργή'; accessState.dataset.tone = 'good'; }
          else if (/δεν έχει ενεργοποιηθεί|ανακλήθηκε/.test(st)) { accessState.textContent = 'Δεν έχει δοθεί'; accessState.dataset.tone = 'muted'; }
          else if (/δίνεται μόνο σε εγκαταστάσεις συνδεδεμένες|Ο έλεγχος δεν είναι διαθέσιμος/.test(st)) { accessState.textContent = 'Μη διαθέσιμη'; accessState.dataset.tone = 'muted'; }
          else if (/Διαθέσιμο μετά την ενεργοποίηση/.test(st)) {
            // 3.0.67 (Α8γ): an ended package is renewed, not «activated».
            const subNow = ((typeof currentPortalStatus !== 'undefined' && currentPortalStatus) || {}).subscription || {};
            const svc = String(((subNow.service_access || {}).state) || subNow.status || '').toLowerCase();
            accessState.textContent = ['expired','suspended'].includes(svc) ? 'Μετά την ανανέωση του πακέτου' : 'Μετά την ενεργοποίηση υποστήριξης'; accessState.dataset.tone = 'muted';
          }
          // 3.0.59 (Π1 A/A 83 ζ, 84 ν): before pairing it is simply not available yet — not «Χρειάζεται έλεγχο».
          else if (/Συνδέστε πρώτα το Smart Pro System με το Portal/.test(st)) { accessState.textContent = 'Μετά τη σύνδεση και το πακέτο'; accessState.dataset.tone = 'muted'; }
          else if (/Έλεγχος/.test(st)) { accessState.textContent = 'Έλεγχος…'; accessState.dataset.tone = 'muted'; }
          // 3.0.59: «Χρειάζεται έλεγχο» only for a real problem; anything else is «not yet available».
          else if (/Απαιτείται|δεν ολοκληρώθηκε|πρέπει να ανακληθεί/.test(st)) { accessState.textContent = 'Χρειάζεται έλεγχο'; accessState.dataset.tone = 'attention'; }
          else {
            // 3.0.61 (A/A 96 στ): whatever the card says, before the Portal connection it is «after connection and package».
            const portalBadge = document.getElementById('portalConnectionBadge');
            const notPaired = portalBadge && /Δεν έχει συνδεθεί|ΧΩΡΙΣ ΣΥΝΔΕΣΗ|Χωρίς σύνδεση/i.test(String(portalBadge.textContent || ''));
            const portalNow = (typeof currentPortalStatus !== 'undefined' && currentPortalStatus) || {};
            const sub = portalNow.subscription || {};
            const hasPackage = ['care','advanced','complete'].includes(String(sub.plan || '')) && sub.available !== false;
            accessState.textContent = notPaired ? 'Μετά τη σύνδεση και το πακέτο' : (hasPackage ? 'Μετά την ενεργοποίηση υποστήριξης' : 'Μετά την επιλογή πακέτου'); accessState.dataset.tone = 'muted';
          }
        };
        paintAccess();
        new MutationObserver(paintAccess).observe(adminCard, {attributes:true, childList:true, characterData:true, subtree:true});
        // 3.0.64: repaint when the Portal status arrives (it decides «μετά την ενεργοποίηση» vs «μετά την επιλογή πακέτου»).
        document.addEventListener('sps:support-time', paintAccess);
      }
      // Status bar in three parts: package | remaining days | Portal.
      const planBox = document.getElementById('compactSubInfo');
      const daysLine = planBox ? planBox.querySelector('small') : null;
      if (planBox && daysLine) {
        const daysBox = document.createElement('div');
        daysBox.className = 'sps-days-box';
        daysBox.append(daysLine);
        planBox.after(daysBox);
        // 3.0.43 — support time next to the remaining days.
        const timeBox = document.createElement('div');
        timeBox.className = 'sps-time-box';
        timeBox.innerHTML = '<span class="sps-strip-label">Χρόνος υποστήριξης</span><span class="sps-time-line"><b class="sps-time-value">—</b><a class="sps-time-topup" target="_blank" rel="noopener" hidden>Προσθήκη ↗</a></span>';
        daysBox.after(timeBox);
        const timeValue = timeBox.querySelector('.sps-time-value');
        const timeTopup = timeBox.querySelector('.sps-time-topup');
        const paintTime = (st) => {
          if (!st || !st.applies || st.available_minutes === null || st.available_minutes === undefined) {
            timeValue.textContent = '—'; timeValue.dataset.tone = 'muted'; timeTopup.hidden = true; return;
          }
          timeValue.textContent = String(Number(st.available_minutes)) + '′';
          timeValue.dataset.tone = st.blocked ? 'warn' : 'good';
          timeBox.title = st.blocked ? 'Για νέο αίτημα χρειάζονται τουλάχιστον ' + Number(st.minimum_minutes || 30) + '′.' : '';
          if (st.blocked && st.topup_url) { timeTopup.href = st.topup_url; timeTopup.hidden = false; } else { timeTopup.hidden = true; }
        };
        document.addEventListener('sps:support-time', (ev) => paintTime(ev.detail));
        const planLabel = document.createElement('span');
        planLabel.className = 'sps-strip-label';
        planLabel.textContent = 'Πακέτο';
        planBox.prepend(planLabel);
      }
      body.classList.add('sps-one-screen');
    } catch (err) {
      // Never break the page: the previous layout simply stays.
      console.error('Smart Pro one-screen layout', err);
    }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded',init,{once:true});
  else init();
})();
