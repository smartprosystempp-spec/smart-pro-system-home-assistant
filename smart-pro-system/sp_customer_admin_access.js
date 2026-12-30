"use strict";
(() => {
  // Customer-facing operational flow: no transfer code, no installation token,
  // no raw secret, no local storage, no dependency on the Access QA add-on.
  const root = document.getElementById('portalConnectedView');
  if (!root) return;
  const card = document.createElement('section');
  card.id = 'sps-customer-admin-access';
  card.style.cssText = 'margin:16px 0;padding:18px;border:1px solid #405573;border-radius:14px;background:rgba(17,28,48,.94);color:#ecf4ff';
  card.setAttribute('aria-label','Πρόσβαση διαχειριστή Smart Pro');
  const title = document.createElement('h3'); title.textContent='Πρόσβαση διαχειριστή Smart Pro'; title.style.margin='0 0 8px';
  const info = document.createElement('p'); info.textContent='Τα στοιχεία του λογαριασμού στέλνονται κρυπτογραφημένα μόνο στη Smart Pro.';
  const state = document.createElement('p'); state.setAttribute('role','status'); state.textContent='Έλεγχος διαθεσιμότητας…';
  const note = document.createElement('p'); note.style.cssText='font-size:13px;opacity:.8'; note.textContent='Η δημιουργία λογαριασμού δεν ανοίγει αυτόματα τεχνική συνεδρία ούτε αλλάζει τη συνεχή παρακολούθηση.';
  const controls = document.createElement('div');controls.style.display='none';
  // 3.0.47: revoking is a separate, deliberate step — never the same blue button as activating.
  const revokeOpen=document.createElement('button');revokeOpen.type='button';revokeOpen.textContent='Θέλω να ανακαλέσω την πρόσβαση…';revokeOpen.style.cssText='display:none;margin-top:6px;padding:0;border:0;background:none;color:#ffb4b4;text-decoration:underline;cursor:pointer;font:inherit';
  const explanation=document.createElement('p'); explanation.textContent='Η ενέργεια παραχωρεί πλήρη δικαιώματα διαχειριστή σε ξεχωριστό λογαριασμό Smart Pro. Επιβεβαιώστε μόνο εάν το επιθυμείτε.';
  const prompt=document.createElement('label');prompt.style.cssText='display:block;margin:12px 0';
  const input=document.createElement('input');input.type='checkbox';input.style.marginRight='8px';prompt.appendChild(input);
  const consentText=document.createElement('span');consentText.textContent='Επιβεβαιώνω ότι επιτρέπω στη Smart Pro να δημιουργήσει ξεχωριστό λογαριασμό με πλήρη δικαιώματα διαχειριστή.';prompt.appendChild(consentText);
  const submit=document.createElement('button');submit.type='button';submit.textContent='Ενεργοποίηση πρόσβασης Smart Pro'; submit.style.cssText='padding:10px 14px;background:#2d88c7;color:#fff;border-radius:9px;border:0;cursor:pointer';
  const retry=document.createElement('button');retry.type='button';retry.textContent='Ανανέωση κατάστασης';retry.style.cssText='margin-left:8px;padding:10px 14px;border:1px solid #5b8cb1;border-radius:9px;background:transparent;color:#e7f1ff;cursor:pointer';
  controls.append(explanation,prompt,submit,retry);
  // 3.0.52 (A/A 49): last attempts and their outcome, in plain Greek.
  const hist=document.createElement('details');hist.style.cssText='margin-top:10px;font-size:13px;display:none';
  const histSum=document.createElement('summary');histSum.textContent='Τελευταίες ενέργειες';histSum.style.cursor='pointer';
  const histList=document.createElement('ul');histList.style.cssText='margin:6px 0 0 18px;padding:0';hist.append(histSum,histList);
  card.append(title,info,state,revokeOpen,controls,hist,note);
  revokeOpen.addEventListener('click',()=>{revokeOpen.style.display='none';controls.style.display='block';});
  root.appendChild(card);
  let current=null, busy=false;
  const url=(typeof portalCurrentPath==='function'?portalCurrentPath():(window.location.pathname.endsWith('/')?window.location.pathname:window.location.pathname+'/'))+'api/sp-customer-admin/';
  const labels={not_eligible:'🔒 Διαθέσιμο μετά την ενεργοποίηση της απομακρυσμένης υποστήριξης, με πακέτο που την περιλαμβάνει. Θα λάβετε email όταν είναι η σειρά σας.',absent:'Η πρόσβαση δεν έχει ενεργοποιηθεί.',active:'✓ Η πρόσβαση Smart Pro είναι ενεργή και τα στοιχεία παραδόθηκαν. Δεν χρειάζεται κάτι άλλο από εσάς.',incomplete:'Η δημιουργία λογαριασμού δεν ολοκληρώθηκε. Απαιτείται ελεγχόμενη ανάκληση.',undelivered_revoke_only:'Η παράδοση δεν επιβεβαιώθηκε. Ο λογαριασμός υπάρχει και πρέπει να ανακληθεί πριν από νέα προσπάθεια.',review_required:'Απαιτείται έλεγχος διαχειριστή πριν από οποιαδήποτε αλλαγή.',portal_unpaired:'Συνδέστε πρώτα το Smart Pro System με το Portal.',untrusted_ingress:'Η διαχειριστική φόρμα διατίθεται μόνο μέσω της ασφαλούς διεπαφής Home Assistant.',ha_admin_required:'Μόνο επαληθευμένος διαχειριστής Home Assistant μπορεί να εγκρίνει πρόσβαση.'};
  const codeText={enrolled_pending_portal_receipt:'Ο λογαριασμός δημιουργήθηκε και τα στοιχεία παραδόθηκαν στη Smart Pro.',revoked_verified:'Η πρόσβαση ανακλήθηκε.',auto_revoked_verified:'Η συνδρομή έληξε· ο λογαριασμός Smart Pro αφαιρέθηκε αυτόματα.',auto_already_absent:'Η συνδρομή έληξε· δεν υπήρχε πια λογαριασμός Smart Pro.',already_absent:'Δεν υπήρχε λογαριασμός για ανάκληση.',handoff_uncertain_manual_review:'Ο λογαριασμός δημιουργήθηκε, αλλά η παράδοση στη Smart Pro δεν επιβεβαιώθηκε. Πατήστε «Ανάκληση πρόσβασης» και δοκιμάστε ξανά.',portal_not_ready_no_user_write:'Η Smart Pro δεν ήταν έτοιμη να παραλάβει (π.χ. εκκρεμεί προηγούμενη παραλαβή). Δεν δημιουργήθηκε λογαριασμός· δοκιμάστε ξανά σε λίγο.',portal_unavailable_no_user_write:'Δεν υπήρξε επικοινωνία με τη Smart Pro. Δεν δημιουργήθηκε λογαριασμός· δοκιμάστε ξανά σε λίγο.',account_exists_manual_review:'Υπάρχει ήδη λογαριασμός Smart Pro.',already_attempted_manual_review:'Έγινε ήδη μία προσπάθεια· ανανεώστε τη σελίδα πριν από νέα.',approval_denied_no_write:'Η έγκριση έληξε· ανανεώστε τη σελίδα και ξαναδοκιμάστε.',not_eligible_no_write:'Δεν είναι ακόμη διαθέσιμο για το πακέτο σας.',action_uncertain_manual_review:'Το αποτέλεσμα είναι αβέβαιο· επικοινωνήστε με τη Smart Pro.'};
  function paintHistory(rows){
    histList.textContent='';
    (Array.isArray(rows)?rows.slice().reverse():[]).forEach(r=>{const li=document.createElement('li');const d=new Date((r.t||0)*1000);
      li.textContent=d.toLocaleString('el-GR',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})+' · '+(r.op==='revoke'?'Ανάκληση':'Δημιουργία')+' · '+(codeText[r.code]||r.code);histList.appendChild(li);});
    hist.style.display=histList.children.length?'block':'none';
  }
  async function refresh() {
    if (busy) return;
    state.textContent='Έλεγχος κατάστασης…';controls.style.display='none';revokeOpen.style.display='none';input.checked=false;
    try {
      const response=await fetch(url+'status',{credentials:'same-origin',cache:'no-store',redirect:'error'});
      if (!response.ok) {
        // 3.0.66: say why, when the add-on knows it.
        let bad={};try{bad=await response.json();}catch(_){}
        if (bad && bad.status==='portal_invalid_url'){current=null;state.textContent='Η Πρόσβαση Smart Pro δίνεται μόνο σε εγκαταστάσεις συνδεδεμένες με το smart-pro-system.gr. Δεν δημιουργήθηκε λογαριασμός.';return;}
        throw Error('readback_failed');
      }
      const d=await response.json();
      current=d;paintHistory(d.history);
      state.textContent=labels[d.status]||'Η κατάσταση δεν επιβεβαιώθηκε. Δεν εκτελέστηκε ενέργεια.';
      if (d.operation==='activate' && d.consent_token) {
        explanation.textContent='Η Smart Pro αποκτά δικό της λογαριασμό με πλήρη δικαιώματα διαχειριστή. Μπορείτε να τον ανακαλέσετε όποτε θέλετε.';
        consentText.textContent='Επιβεβαιώνω ότι επιτρέπω τη δημιουργία ξεχωριστού λογαριασμού με πλήρη δικαιώματα διαχειριστή.';submit.textContent='Ενεργοποίηση πρόσβασης Smart Pro';submit.style.background='#2d88c7';controls.style.display='block';
      } else if(d.operation==='revoke' && d.consent_token) {
        explanation.textContent='Η ανάκληση διαγράφει τον λογαριασμό Smart Pro από το Home Assistant. Η Smart Pro δεν θα μπορεί να συνδεθεί στο Home Assistant μέχρι να δώσετε ξανά πρόσβαση.';
        consentText.textContent='Επιβεβαιώνω ότι θέλω να ανακαλέσω τον λογαριασμό διαχειριστή Smart Pro.';submit.textContent='Ανάκληση πρόσβασης';submit.style.background='#b42318';
        if (d.status==='active') { revokeOpen.style.display='inline-block'; } else { controls.style.display='block'; }
      }
    } catch(_) { current=null; state.textContent='Ο έλεγχος δεν είναι διαθέσιμος. Δεν δημιουργήθηκε λογαριασμός.'; }
  }
  submit.addEventListener('click',async()=>{
    if(busy||!current||!current.consent_token)return;
    const expected=current.operation==='activate'?'ΕΓΚΡΙΝΩ':'ΑΝΑΚΛΗΣΗ';
    if(!input.checked){state.textContent='Επιβεβαιώστε πρώτα την επιλογή σας.';return;}
    busy=true;submit.disabled=true;retry.disabled=true;state.textContent='Έλεγχος έγκρισης και ασφαλής εκτέλεση. Μην επαναλάβετε την ενέργεια.';
    // 3.0.67: the approval lasts 3 minutes — take a fresh one now, so the first press works even if the window stayed open.
    try {
      const fresh=await (await fetch(url+'status',{credentials:'same-origin',cache:'no-store',redirect:'error'})).json();
      if(fresh && fresh.operation===current.operation && fresh.consent_token){current.consent_token=fresh.consent_token;}
      else{busy=false;submit.disabled=false;retry.disabled=false;current=null;state.textContent='Η κατάσταση άλλαξε. Δεν εκτελέστηκε ενέργεια.';setTimeout(refresh,800);return;}
    } catch(_) {}
    const payload={operation:current.operation,consent_token:current.consent_token,confirmation:expected};
    current=null;
    try {
      const response=await fetch(url+'action',{method:'POST',mode:'same-origin',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json','X-Smart-Pro-Admin-Action':'v1'},body:JSON.stringify(payload)});
      const result=await response.json();
      if(!response.ok){state.textContent=codeText[result.code]||('Η ενέργεια δεν επιβεβαιώθηκε ('+String(result.code||'έλεγχος')+'). Ελέγξτε την κατάσταση και μην επαναλάβετε τη δημιουργία.');}
      else if(result.code==='enrolled_pending_portal_receipt')state.textContent='Η πρόσβαση ενεργοποιήθηκε και τα στοιχεία παραδόθηκαν κρυπτογραφημένα στη Smart Pro.';
      else if(result.code==='revoked_verified')state.textContent='Η πρόσβαση ανακλήθηκε επιτυχώς.';
      else state.textContent='Αποτέλεσμα: '+String(result.code||'μη επιβεβαιωμένο');
    } catch(_) {state.textContent='Το αποτέλεσμα είναι αβέβαιο. Μην επαναλάβετε τη δημιουργία. Ελέγξτε τους χρήστες Home Assistant και το Admin Portal.';}
    finally {busy=false;controls.style.display='none';submit.disabled=false;retry.disabled=false;input.checked=false;setTimeout(()=>{const keep=state.textContent;refresh().then(()=>{state.textContent=keep;});},1500);}
  });
  retry.addEventListener('click',refresh);
  refresh();
})();
