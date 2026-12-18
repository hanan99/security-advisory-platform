<!--
The in-app Guide in ITALIAN (sidebar "Guide", route /guide, switch
"Italiano"), rendered by dashboard/dashboard/pages/guide_page.py.

KEEP IN SYNC with dashboard/docs/in-app-guide.md (English): the same
sections, in the same order, with the same ids, the same
"{#id .calendar-only}" flags, "<!-- calendar-only -->" blocks and
"<!-- flow -->" marker. tests/test_in_app_guide.py fails otherwise.
Change both files together.

UI labels (pages, buttons, statuses, filters) stay in English, exactly as
the app shows them, in bold or quotes; the text around them is Italian.

Format: as described at the top of in-app-guide.md.
-->

## 1. Il flusso di lavoro quotidiano {#daily-workflow}

Ecco come gestiamo un advisory, dal momento in cui il sistema lo trova a quando ogni cliente
coinvolto è aggiornato.

<!-- flow -->

In breve:

1. **Trovare** gli advisory nuovi e aggiornati (**Dashboard**, pagina **Advisories**).
2. **Analizzare** ciascuno: quali clienti sono davvero coinvolti? Assegnarli.
3. **Pianificare** l'aggiornamento con ogni cliente coinvolto.
4. **Completare**: segnare ogni cliente come **Updated** e inserire il tempo impiegato.
5. Advisory che non riguardano nessuno: **Not applicable**.

### a. Trovare i nuovi advisory {#finding-advisories}

Il sistema raccoglie gli advisory dai vendor tre volte al giorno (07:30, 10:30 e 13:30 ora
italiana). Iniziate la giornata dalla **Dashboard**.

1. Guardate **Today's CVEs**: gli advisory che il nostro sistema ha trovato o visto cambiare
   **oggi**, **solo per i prodotti monitorati** (prodotti con il monitoraggio attivo, vedi
   [Prodotti e monitoraggio](#products-page)).
2. Guardate **Last 7 days** per lo stesso elenco sull'ultima settimana (oggi incluso), ad
   esempio dopo un giorno di assenza.
3. Ogni riga mostra un'etichetta:
   - **New**: il nostro sistema ha visto questo advisory per la prima volta in quel periodo.
   - **Updated**: il vendor ha cambiato qualcosa di visibile (titolo, descrizione, CVSS,
     severità, date, CVE o prodotti). Le modifiche ai soli dati grezzi del vendor non contano.
4. **Detected** è il momento in cui *il nostro sistema* ha notato l'advisory o la modifica, non la
   data di pubblicazione del vendor. **Status** è lo stato attuale dell'advisory nel nostro
   flusso di lavoro.
5. Le card mostrano al massimo 3 righe. Cliccate **Show all** per aprire la pagina
   **Advisories** con esattamente gli advisory contati dalla card.
6. Cliccate un advisory per aprirne la pagina e analizzarlo.

Nella pagina **Advisories** potete anche cercare gli advisory da soli: per ID advisory, titolo o
CVE, e filtrare per vendor, severità, CVSS minimo, stato, prodotto, date di pubblicazione e di
aggiornamento, e **Monitoring products only**. Vedi [Advisories](#advisories-page).

### b. Analizzare un advisory {#reviewing-advisory}

Aprite l'advisory e leggetelo: la **descrizione**, le **CVE**, il **CVSS** e la severità, e gli
**Affected Products** (quali versioni sono vulnerabili e come correggerle). Poi:

1. Impostate lo stato **Workflow** (barra in alto) su **Reviewing**, così gli altri sanno che ci
   state lavorando.
2. Andate su **Potentially affected clients**. Sono tutti i clienti che hanno questo vendor, una
   riga per cliente e CVE. Essere in questo elenco **non** significa essere coinvolti.
3. Per ogni cliente e CVE verificate se il cliente usa davvero un prodotto e una versione
   vulnerabili. Ogni riga ha due scelte affiancate, **Affected [ ]   Not affected [ ]**; al
   massimo una è spuntata:
   - Se sì: spuntate **Affected**. Lo stato del cliente parte da **Reviewing**.
   - Se no: spuntate **Not affected**. Sotto compare "by <nome>, <data>", la riga diventa grigia e
     passa in fondo all'elenco.
   - Mentre una è spuntata, l'altra è grigia e non si può spuntare. Per cambiare scelta, togliete
     prima la spunta da quella spuntata: la riga torna "non verificata" e si possono spuntare di
     nuovo entrambe.

   I clienti Not affected non contano per il completamento. Delivery e Control room vedono le
   scelte ma non possono cambiarle.
   Dopo aver spuntato **Affected** si apre una **Note** (facoltativa; **Skip** non salva nulla):
   testo libero, ad esempio la versione attuale del cliente e quella a cui aggiornare. La piccola
   icona accanto ad **Affected** la riapre; passateci sopra con il mouse per vederne l'inizio. È per
   cliente e CVE in questo advisory, visibile anche nella pagina del cliente, in **My Workspace**
   e in **Workflow**, con chi l'ha modificata per ultimo. Togliendo la spunta da **Affected** viene
   nascosta (resta salvata e ricompare spuntandola di nuovo). Delivery e Control room possono
   leggerla.
   **Molte righe in una volta**: **Mark all as Not affected** o **Mark all as Affected**
   nell'intestazione della card, oppure il menu **⋯** accanto al nome di un cliente (**All CVEs
   Affected** / **All CVEs Not affected**, solo per quel cliente). Vedi
   [Pagina dell'advisory](#advisory-page).
4. Impostate l'advisory su **Applicable** appena almeno un cliente è coinvolto. Se nessun cliente
   è coinvolto, impostatelo su **Not applicable** (vedi [passo e](#not-applicable)): i clienti che
   non avete verificato vengono allora segnati **Not affected** automaticamente.
5. Per ogni cliente coinvolto scegliete chi lo verifica in **Review** (la fase di Review), ad
   esempio voi stessi. La scelta è per cliente: la stessa persona compare su tutte le righe CVE di
   quel cliente.
6. Più tardi, quando l'aggiornamento è pianificato, scegliete chi lo installa in **Scheduled** (la
   fase Scheduled).

Le persone assegnate vedono la voce nel loro **My Workspace** e nel badge blu della barra
laterale. Potete assegnare anche dalla vista **By client** della **Review Queue**.

### c. Pianificare l'aggiornamento {#scheduling}

Dopo aver scritto al cliente e concordato quando verrà installato l'aggiornamento:

1. Impostate lo stato del cliente su **Scheduled**: nella pagina dell'advisory o del cliente (su
   una qualsiasi riga CVE), oppure per l'intera voce in **My Workspace** o nella pagina
   **Workflow**. In entrambi i casi **tutte le CVE dell'advisory per quel cliente** diventano
   Scheduled insieme, tranne quelle segnate **Not affected** (a mano o automatico), che restano
   Not affected; quelle non verificate diventano Affected.
2. Verificate che qualcuno sia assegnato in **Scheduled**.

<!-- calendar-only -->
Con il **Calendar** attivo, impostare Scheduled apre la **finestra di pianificazione**:

1. Scegliete il giorno nel piccolo calendario. I numeri sui giorni indicano le patch già
   pianificate quel giorno (passateci sopra per vederle).
2. Cliccate una o più **fasce orarie**: 08:30–10:30, 10:30–12:30, **Lunch break** (pausa pranzo)
   12:30–14:00, 14:00–16:00, 16:00–18:00 (non devono essere consecutive), oppure **Whole day**
   (08:30–18:00) per le quattro fasce di 2 ore. Whole day lascia la Lunch break com'è: copre già
   quell'orario, quindi con essa la data è semplicemente "whole day". Cliccate di nuovo una fascia
   per deselezionarla. Per oggi le fasce già passate non si possono scegliere.
   Una fascia con "2 other patches in this slot" ha già patch pianificate in quell'orario
   (passateci sopra per vederle). Aggiungete una **breve nota** se volete.
3. Cliccate **Schedule** (serve almeno una fascia). Stato e data vengono salvati insieme;
   **Cancel** non salva nulla.

La data appartiene all'intera voce del cliente (tutte le CVE dell'advisory per quel cliente):

- La finestra si apre **una volta** e la data vale per tutte le CVE della voce (diventano tutte
  Scheduled insieme).
- **Updated** mantiene la data. La data sparisce quando nessuna CVE della voce è più Scheduled o
  Updated.

La data pianificata compare poi (ad esempio "30-10-2026 08:30–10:30, 14:00–16:00" o "30-10-2026
whole day") sulla riga del cliente, in **My Workspace**, nella pagina **Workflow**, nella pagina
**Calendar** e nella card **Patches this week** della dashboard. Per spostarla usate **Change
date**; se l'aggiornamento salta, usate **Cancel schedule** (il cliente torna a Reviewing).
<!-- /calendar-only -->

### d. Completare {#completing}

Quando l'aggiornamento è installato presso il cliente:

1. Impostate lo stato del cliente su **Updated** (nella pagina dell'advisory, nella pagina del
   cliente, in **My Workspace** o nella pagina **Workflow**). Tutte le CVE dell'advisory per quel
   cliente diventano Updated insieme (non quelle Not affected). Funziona allo stesso modo da ogni
   pagina (pagina dell'advisory, pagina del cliente, My Workspace, Workflow, Calendar): le stesse
   finestre, lo stesso risultato.
2. Si apre la finestra **Remediation time** con **un solo** campo per il cliente su questo
   advisory, qualunque sia il numero di CVE (indica le CVE che diventano Updated). Inserite ore e
   minuti impiegati (più di 0, al massimo 99h 59m). Nulla viene salvato finché non cliccate
   **Save**.
   - Se più tardi impostate Updated un'altra CVE dello stesso cliente e advisory, il tempo viene
     chiesto di nuovo, già compilato con quello finora: salvando lo sostituite (resta un solo tempo).
   - Ogni advisory ha il proprio tempo per il cliente: una CVE presente in più advisory conta nel
     tempo di ciascun advisory.
   - Clienti **Analysis only** (tipo di contratto **Analisi**): nessun tempo di remediation.
     Impostandoli Updated non viene chiesto nessun tempo: si apre invece una piccola conferma
     **"Mark as Updated?"** (la stessa in ogni pagina; Cancel non cambia nulla). Nei Reports la loro
     remediation è sempre 0.
   - **Assegnato a Delivery**: quando la persona sullo stage **Scheduled** del cliente è un utente
     Delivery, la finestra dice "Assigned to Delivery: time optional" e **Save** funziona con il
     campo vuoto (o 0): non viene salvato nessun tempo (0 nei Reports). Un tempo inserito viene
     salvato come sempre. Con un utente CVE sullo stage Scheduled, o nessuno, il tempo serve ancora.
   - **Done on** (facoltativo, sotto il tempo): quando l'aggiornamento è stato fatto davvero, se non
     adesso, ad esempio un lavoro fatto la settimana scorsa e registrato oggi. Una data (oggi o
     prima, mai dopo) e, se volete, una fascia oraria (le fasce del Calendar, Lunch break compresa,
     o Whole day). Lasciato vuoto non cambia nulla: conta il momento in cui salvate. È una sola data
     per il cliente e l'advisory (tutte le sue CVE); se impostate le CVE su Updated in momenti
     diversi, conta l'ultimo Done on inserito. Non viene proposto quando il cliente ha già una data
     pianificata nel Calendar: resta quella la data dell'aggiornamento.
3. Quando **ogni cliente coinvolto è Updated per ogni CVE**, l'advisory diventa **Completed** da
   solo. Non dovete cambiare lo stato dell'advisory.

La barra in alto dell'advisory mostra **Time spent so far** (una volta Completed: **Time spent
(total)**). Passateci sopra o cliccatelo per il dettaglio per cliente (un tempo ciascuno), con chi
l'ha inserito e quando.

- **Advisory work**: il tempo dedicato all'advisory stesso e non a un singolo cliente, ad esempio
  l'analisi. Cliccate la **matita** accanto a Time spent per impostarlo (da 0 a 99h 59m). Si somma
  al totale. Nei **Reports** conta sempre come tempo di **remediation** (vedi Reports).
- Per correggere il tempo di un cliente, cliccate la matita accanto al tempo sulla prima riga CVE
  di quel cliente. La stessa finestra mostra il **Done on** del cliente: cambiatelo, oppure
  svuotatelo e salvate per toglierlo. Il dettaglio lo mostra accanto al cliente ("done on
  12-11-2026"). Per un cliente **Analysis only** la riga dice "Analysis only: no remediation time"
  e la matita cambia solo il **Done on**.
- I tempi inseriti per CVE prima del 19-11-2026 sono stati sommati nell'unico tempo per cliente e
  advisory (nulla perso).

### e. Advisory che non ci riguardano {#not-applicable}

Se nessun cliente è coinvolto, impostate lo stato Workflow dell'advisory su **Not applicable**.
Esce dalla **Review Queue** e per esso non viene mostrato lavoro sui clienti nella pagina
**Workflow** né in **My Workspace**. Per chiuderne molti in una volta usate la
[modifica multipla](#bulk-status) della pagina **Advisories**.

**I clienti vengono segnati Not affected automaticamente.** Prima del salvataggio una conferma
spiega cosa succederà, ad esempio "19 clients (38 client + CVE rows not checked yet) will be
marked Not affected" e "2 clients have work on this advisory; they keep their status".

- Ogni cliente con questo vendor riceve **Not affected** sulle CVE **non ancora verificate**, a
  vostro nome e con la data di adesso.
- Un cliente con **qualsiasi lavoro** sull'advisory resta com'è: una CVE Affected (Reviewing,
  Scheduled o Updated), una persona assegnata, tempo registrato, una nota o una data pianificata.
- Le CVE già segnate Not affected a mano da qualcuno restano sue.
- Impostate l'advisory su **qualsiasi altro stato** (o fate **Undo** di una modifica multipla) e
  esattamente queste righe tornano "non verificate". Una riga che nel frattempo avete modificato a
  mano è vostra e resta.
- Lo fa solo il Not applicable impostato da una persona; la chiusura automatica descritta sotto
  no.
- Gli advisory che erano già Not applicable hanno ricevuto gli stessi segni una volta sola. Quelli
  chiusi dalla pulizia del go-live mostrano **by system (go-live cleanup)**.

Un advisory che avete impostato su Not applicable **resta** Not applicable. Solo gli advisory
chiusi dal **sistema** possono tornare **New** da soli:

- I vecchi advisory chiusi in blocco al go-live tornano quando il vendor pubblica un
  aggiornamento visibile (e anche i loro segni Not affected tornano "non verificati").
- Se la chiusura automatica è attiva, un advisory il cui vendor **non è usato da nessun cliente**
  viene chiuso all'arrivo; la sua pagina mostra "Not applicable automatically: no client has this
  vendor" accanto allo stato. Torna quando un cliente acquisisce quel vendor, oppure quando il
  vendor lo aggiorna e un cliente ora ha quel vendor.

Queste modifiche compaiono in [Recent Changes](#recent-changes) come fatte da **system**, tranne la
chiusura automatica stessa (riempirebbe la pagina; la riapertura invece compare).

## 2. L'app, pagina per pagina {#pages}

La barra laterale a sinistra apre ogni pagina. Su uno schermo stretto apritela con il pulsante
menu in alto. Gli elenchi conservano filtri, ordinamento e pagina nell'indirizzo, così un
ricaricamento, un link copiato o il pulsante Indietro del browser li riaprono come erano. Le
pagine di dettaglio hanno un link **Back to …**.

### Dashboard {#dashboard}

In alto, cinque numeri (**Advisories (last 30 days)**, **In review**, **Scheduled**,
**Applicable**, **Monitoring Products**). Sotto, le card in righe da due: **Today's CVEs** |
**Work in progress**, **Last 7 days** | **To check**, poi **Reports**. Su uno schermo
stretto sono in una sola colonna, nello stesso ordine. Le card con elenco mostrano alcune righe in
un riquadro scorrevole; **Show all** apre l'elenco completo.

| Card | Cosa mostra | Clic |
|---|---|---|
| **Advisories (last 30 days)** | Advisory pubblicati o aggiornati dal vendor negli ultimi 30 giorni. | Advisories, "Last 30 days" |
| **In review** | Voci cliente con stato Reviewing. | Workflow, Reviewing |
| **Scheduled** | Voci cliente con stato Scheduled. | Workflow, Scheduled |
| **Applicable** | Advisory con stato Applicable (in attesa degli aggiornamenti dei clienti). | — |
| **Monitoring Products** | Prodotti con il monitoraggio attivo. | Products, Monitoring |
| **To check** | Advisory New che potrebbero riguardare almeno un cliente (un cliente ha il vendor; il monitoraggio non serve), i più recenti per primi. Mostra quanti clienti, mai quali. | Show all: Advisories, "Has potentially affected clients" + New |
| **Today's CVEs** | Advisory per prodotti monitorati che il nostro sistema ha trovato o visto cambiare oggi (vedi [Trovare i nuovi advisory](#finding-advisories)). | Show all: Advisories, "Detected today" |
| **Last 7 days** | Lo stesso negli ultimi 7 giorni. | Show all: Advisories, "Detected in the last 7 days" |
| **Work in progress** | Voci aperte assegnate a qualcuno, tutti i dipendenti, le assegnazioni più recenti per prime. | Show all: Workflow |
| **Reports** | Due grandi pulsanti: **Client based report** e **Vendor based report**. | [Reports](#reports), con quella base scelta |

**Stato di workflow negli elenchi** (utenti CVE): le righe di **Today's CVEs**, **Last 7 days** e
**To check** hanno un piccolo menu **Status**, vedi [Menu dello stato negli elenchi](#list-status).

<!-- calendar-only -->
Con il Calendar attivo c'è anche **Patches this week** (ultima riga, accanto a Reports): le
patch pianificate questa settimana (da lunedì a domenica) con data e ora, cliente, advisory, chi le
installa e lo stato nei colori del Calendar (Scheduled blu, Updated verde con segno di spunta,
Overdue rosso), e quante sono in ritardo in tutto. **Show all** apre la vista settimanale del
Calendar.
<!-- /calendar-only -->

### Advisories {#advisories-page}

Tutti gli advisory raccolti, 20 per pagina, i più recenti per primi.

- **Search**: ID advisory, titolo o CVE (basta una parte).
- **Vendors** (spuntatene uno o più), **Severity**, **Min CVSS**, **Status**, **Product** (parte
  del nome di un prodotto).
- **Published** da–a e **Updated** da–a. Con entrambi impostati, un advisory corrisponde se è
  stato pubblicato **o** aggiornato in quei periodi. **Last 7 days** / **Last 30 days** li
  compilano entrambi.
- **Sort by** data di pubblicazione, di aggiornamento o di rilevamento (quando il nostro sistema
  ha visto l'ultima modifica reale), dal più recente o dal più vecchio.
- **Monitoring products only**: solo gli advisory su un prodotto con monitoraggio attivo.
- **Has potentially affected clients**: solo gli advisory il cui vendor è usato da almeno un
  cliente.
- Le etichette che arrivano dai link della dashboard (**Detected today**, **Detected in the last
  7 days**, **Priority queue**, **Has potentially affected clients**): si tolgono con la loro ×.
- **Save search** (utenti CVE): date un nome ai filtri attuali. **Saved searches** (accanto, tutti)
  elenca le vostre: cliccatene una per aprirla, il cestino la elimina. Le ricerche salvate sono
  personali.
- **Export PDF** (in alto a destra, tutti): ogni advisory della ricerca attuale, tutte le pagine,
  nell'ordine dell'elenco, con i filtri scritti in alto. Fino a 5.000 advisory; oltre,
  restringete i filtri.
- **Clear filters** azzera tutto.
- Menu **Status** su ogni riga (utenti CVE): cambia lo stato di workflow di un advisory senza
  aprirlo, vedi [Menu dello stato negli elenchi](#list-status).
- **Select** (utenti CVE): cambia lo stato di workflow di molti advisory in una volta, vedi
  [Modificare molti advisory in una volta](#bulk-status).

### Menu dello stato negli elenchi {#list-status}

Nelle schede della dashboard **Today's CVEs**, **Last 7 days** e **To check**, e su ogni riga della
pagina **Advisories**, gli utenti CVE possono cambiare lo stato di workflow di un advisory
direttamente dall'elenco:

- Scegliete **New**, **Reviewing**, **Applicable**, **Not applicable** o **Completed**, gli stessi
  cinque della pagina dell'advisory.
- Funziona esattamente come il menu **Workflow** nella pagina dell'advisory: stessa cronologia e
  stessa riga in Recent Changes; **Not applicable** chiede prima una conferma, con quanti clienti
  verranno segnati Not affected, e un altro stato in seguito annulla quei segni (vedi
  [passo e](#not-applicable)); **Applicable** con tutti i clienti interessati già Updated diventa
  subito **Completed**.
- Cliccare il menu non apre l'advisory; per aprirlo cliccate altrove sulla riga.
- La riga cambia subito: un advisory che non è più New esce da **To check** e i conteggi delle
  schede si aggiornano.
- Delivery e Control room vedono lo stato come etichetta, come prima.
- In modalità selezione (**Select**) le righe mostrano l'etichetta; usate la barra per cambiarne
  molti in una volta.

### Modificare molti advisory in una volta {#bulk-status}

Nella pagina **Advisories** (utenti CVE):

1. Cercate e filtrate finché l'elenco mostra gli advisory che intendete.
2. Cliccate **Select** (accanto a Search / Clear filters). Compaiono le caselle sulle righe e una
   barra sopra l'elenco.
3. Spuntate le righe una per una, oppure usate la barra: **Select all on this page (N)** o
   **Select all N advisories in this search** (tutte le pagine, esattamente i filtri
   dell'elenco). **Clear selection** toglie tutte le spunte. Le righe spuntate restano
   selezionate passando a un'altra pagina della stessa ricerca; una ricerca diversa le azzera.
4. Cliccate **Set workflow status…** e scegliete **New**, **Reviewing**, **Applicable**, **Not
   applicable** o **Completed** (gli stessi cinque della pagina dell'advisory). Confermate "Set N
   advisories to …?".

Cosa succede:

- Al massimo **2.000** advisory per modifica; oltre, restringete la ricerca.
- Con **New** o **Not applicable**, gli advisory con **lavoro sui clienti** (uno stato cliente,
  una persona assegnata, tempo registrato, una nota o una data pianificata) vengono **saltati**.
  Il messaggio dice quanti ("12 have client work and were not changed"); **Show them** li elenca
  con i link.
- Gli advisory già in quello stato restano come sono.
- Not applicable segna i clienti Not affected esattamente come una modifica singola (vedi
  [passo e](#not-applicable)).
- Ogni advisory riceve la propria riga nella sua cronologia; **Recent Changes** mostra **una**
  sola riga per tutta la modifica, ad esempio "Hanna set 85 advisories to Not applicable".
- **Undo** sul messaggio di esito, per **10 minuti** e solo per voi: tutto torna allo stato
  precedente, tranne gli advisory modificati da qualcuno nel frattempo o che nel frattempo hanno
  ricevuto lavoro sui clienti.
- Restate in modalità selezione senza nulla selezionato, pronti per la modifica successiva.
  **Done** nasconde di nuovo le caselle.

### Pagina dell'advisory {#advisory-page}

Tutto su un advisory. Vedi [Analizzare un advisory](#reviewing-advisory) per come usarla.

- **Barra in alto**: vendor, ID advisory, titolo e tipo di fonte; CVSS e severità; date
  Published, Updated e Detected; lo stato **Workflow**; **Time spent** (vedi
  [Completare](#completing)). **View on vendor site** apre la pagina del vendor.
- **Severità**: una sola regola per tutti i vendor: la fascia CVSS del punteggio mostrato
  (0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10 Critical). Senza punteggio (o con 0.0) è la
  valutazione del vendor, altrimenti vuota.
- **Valutazione del vendor**: accanto alla severità, in grigio, la valutazione del vendor quando
  ne dà una, ad esempio **Cisco: Critical** o **Microsoft: Important**. Può essere diversa dalla
  nostra (Cisco valuta Critical alcuni advisory con 8.1; la nostra è High).
- **Punteggio base** (Palo Alto): CVSS e severità sono quelli della pagina di Palo Alto, il suo
  punteggio CVSS-BT (base + maturità dell'exploit, di solito più basso del punteggio base). Il
  punteggio base CVSS è mostrato accanto in grigio, ad esempio **CVSS 4.6 Base 8.2**. Se Palo
  Alto in seguito segnala un exploit, il punteggio sale e l'advisory risulta **Updated**. Un
  override del CVSS o una severità manuale vincono comunque.
- **Note grigie sotto lo stato**:
  - "Not applicable automatically: no client has this vendor" (vedi
    [passo e](#not-applicable)).
  - "From the Fortinet RSS feed; details pending": i dettagli di Fortinet (versioni vulnerabili,
    punteggi per CVE, correzioni) non sono ancora arrivati; il sistema li completa in un'esecuzione
    successiva.
  - "From CERT alert(s) (…)" (VMware): costruito dagli avvisi dei CERT nazionali mentre il sito di
    Broadcom non è leggibile. "CVSS from NVD": il punteggio è quello di NVD; "details pending":
    ancora nessun punteggio.
- Scegliere **Not applicable** chiede prima una conferma, con quanti clienti verranno segnati Not
  affected (vedi [passo e](#not-applicable)).
- **CVSS override** (utenti CVE): cliccate **Edit** accanto al CVSS per inserire un punteggio
  vostro. Sostituisce quello del vendor ovunque e la severità lo segue. Spuntate **N/A (no
  score)** quando l'advisory non ha un vero punteggio: mostra **CVSS N/A**, non conta come CVSS ≥ 7
  (Priority queue, Min CVSS) e finisce in fondo ordinando per CVSS. **Clear** torna a quello del
  vendor.
- **Severity** (utenti CVE): cliccate **Edit** accanto al badge della severità e scegliete
  Critical, High, Medium, Low o None. Una severità manuale vince sempre, sulla valutazione del
  vendor e sulla severità calcolata dal CVSS; gli aggiornamenti del vendor non la cambiano mai.
  Senza di essa, con CVSS N/A si usa la valutazione del vendor (altrimenti None). **Clear** torna
  alla severità calcolata / del vendor.
- Entrambi mostrano un badge **manual** e "set by … on …". Sono nel registro di audit e nella
  cronologia del workflow, ma non sono aggiornamenti del vendor: per questi l'advisory non compare
  in Today's CVEs.
- **CVEs**: gli ID CVE dell'advisory.
- **Description**: il testo del vendor. Elenchi e testi lunghi scorrono nel loro riquadro; **Show
  all** apre il riquadro intero (anche per Affected Products e i clienti).
- **Affected Products**: ogni prodotto con stato, versioni vulnerabili, versioni non vulnerabili /
  corrette e rimedio, e un badge **Monitoring** se lo monitoriamo. Gli utenti CVE possono fare
  **Edit** di un prodotto (i vostri valori sostituiscono quelli del vendor), **Hide** di uno
  elencato per errore dal vendor, **Revert to vendor data**, oppure **Add product**. Queste
  correzioni non contano come aggiornamenti del vendor.
- **Potentially affected clients**: ogni cliente con questo vendor, una riga per CVE: il contratto
  **Analysis** e **Remediation** del cliente per questo vendor, le scelte **Affected** / **Not
  affected** (vedi [Analizzare un advisory](#reviewing-advisory)), lo **Status** del cliente, il tempo impiegato e chi è su **Review** e
  **Scheduled**. Uno stato scelto su una riga vale per tutte le CVE del cliente su questo
  advisory (non quelle Not affected); spuntare solo **Affected** cambia solo quella riga.
  Impostare Updated chiede il tempo (la finestra è la conferma: Cancel non cambia nulla). Le righe Not affected vengono
  per ultime, più chiare (anche nella pagina del cliente, nella Review Queue e in Workflow), con
  chi le ha segnate e quando ("by system (go-live cleanup)" per quelle della pulizia del go-live).
  Sono gli stati di questo advisory: una CVE presente anche in un altro advisory lì ha i propri.
- **Segnare molte righe in una volta** (utenti CVE): nell'intestazione della card dei clienti,
  **Mark all as Not affected** o **Mark all as Affected**; per un solo cliente, il menu **⋯**
  accanto al suo nome (**All CVEs Affected** / **All CVEs Not affected**). **Cambia anche le
  decisioni già prese**:
  - **Not affected**: le righe non verificate e le righe Affected ancora in **Reviewing** diventano
    Not affected (a vostro nome, con la data di adesso). Le righe in **Scheduled** o **Updated**
    (lavoro pianificato o fatto) restano come sono.
  - **Affected**: le righe non verificate e le righe **Not affected** (anche quelle automatiche del
    Not applicable) diventano Affected in Reviewing. Le righe già Affected restano nel loro stato.
  - Le note e i tempi registrati sulle righe restano e non impediscono il cambio.
  - Prima una conferma dice esattamente cosa succede, ad esempio "Mark 28 rows of Fake Client as
    Not affected? 27 are currently Affected (Reviewing) and will be changed. 0 Scheduled / Updated
    rows stay as they are."
  - Nessuna nota viene chiesta (le note si aggiungono dopo, per CVE). Il completamento
    dell'advisory e **To check** si aggiornano come per un singolo cambio.
  - Ogni riga è nella cronologia; Recent Changes mostra **una** sola riga, ad esempio "Hanna marked
    540 rows of VMSA-2026-0007 as Not affected (9 clients)". Il completamento automatico e la
    dashboard si aggiornano come sempre.
- **Analyst Notes**: note per il team. Gli utenti CVE possono aggiungerle, modificarle ed
  eliminarle.
- **Change history**: ogni modifica rilevata dal nostro sistema, con i valori vecchi e nuovi. "Not
  counted" significa che sono cambiati solo i dati grezzi del vendor (non compare in Today's CVEs).
  Un advisory rinominato mostra ad esempio "Advisory ID: BROADCOM-38288 → VMSA-2026-0007" (un
  advisory VMware conosciuto prima dagli avvisi CERT riceve il suo ID vero).

### Review Queue {#review-queue}

Gli advisory ancora in corso: **New**, **Reviewing** o **Applicable**. Due viste:

- **By advisory**: schede New / Reviewing / Applicable, una riga per advisory. Cliccate una riga
  per aprirlo. Un buon punto per vedere ciò che nessuno ha ancora guardato (la scheda New).
- **By client**: una riga per cliente coinvolto e advisory, con lo stato del cliente e chi è su
  **Review** e **Scheduled**. Potete cambiare gli assegnatari direttamente qui. Filtri in più:
  cliente e stato del cliente (**Still open** = Reviewing o Scheduled).

Le due viste condividono i filtri: vendor, severità, CVSS minimo, solo prodotti monitorati, date
di pubblicazione / aggiornamento.

Lo stato di una voce cliente è il **meno avanzato** tra le CVE dell'advisory: "Updated" significa
Updated per tutte.

### My Workspace {#my-workspace}

La vostra lista di cose da fare: le voci in cui **voi** siete assegnati alla **fase attuale**:

- la fase Review finché la voce è Not checked o Reviewing;
- la fase Scheduled finché è Scheduled.

Il badge blu accanto a My Workspace nella barra laterale mostra quante sono.

Colonne: **Client**, **Vendor**, **Advisory**, **CVEs** (come in Workflow), **Client
status**, **Stage** (Review o Scheduled) e **Assigned** (quando). L'elenco scorre dentro la sua
card, anche in orizzontale su uno schermo piccolo.

- Cambiate lo **stato** di una voce direttamente nell'elenco. Vale per **tutte** le CVE
  dell'advisory per quel cliente. Scheduled può aprire la finestra di pianificazione (con il
  Calendar attivo), Updated apre la finestra Time spent.
- Filtri: cliente, stato del cliente, fase (Both stages / Review / Scheduled).
- **Show done** elenca anche le voci in cui la vostra fase è finita, le più recenti per prime.
- Cliccate l'advisory per aprirlo.

### Workflow {#workflow-page}

Chi lavora su quale cliente per quale advisory, per tutto il team. Elenca ogni voce cliente in
gioco: qualcuno è assegnato, ha uno stato cliente, oppure il suo advisory è Reviewing o
Applicable. Gli advisory Not applicable e i clienti non coinvolti non sono elencati.

- **Employee**: All employees; All employees (assigned); My current items; Assigned to me (any
  stage); Unassigned; oppure una persona.
- **Status**: Open (non concluse) per default, All statuses, oppure uno stato. Inoltre **Client** e
  **Vendor**, e **Group by employee**.
- Colonne: **Client**, **Advisory**, **CVEs**, **Client status**, **Review** e **Scheduled**
  (chi), **Last change** e **Vendor**.
- **CVEs**: una per riga, con la sua icona nota (CVE marcate Affected) subito dopo, piena quando
  c'è una nota. Con più di 3, le prime 3 e "+N more" sotto; cliccalo per vederle tutte, **Show
  less** per chiudere.
- La fase attuale della voce è evidenziata.
- Gli utenti CVE possono cambiare qui lo stato di una voce aperta (stesse regole di My
  Workspace).
- Gli utenti CVE **assegnano** direttamente nella tabella: i menu **Review** e **Scheduled**
  elencano le persone assegnabili (CVE e Delivery, mai Control room) e **Unassigned**. Si salva
  subito, come nella pagina dell'advisory: l'assegnatario lo vede in My Workspace e nel suo
  badge. Delivery e Control room vedono solo i nomi.

### Calendar {#calendar .calendar-only}

Le patch pianificate per **mese**, **settimana** o **giorno**: cliente, advisory e sue CVE, quando
e per chi. Usate **Previous**, **Today** e **Next** per spostarvi; cliccate il nome di un giorno
per aprirlo.

- **Settimana** e **giorno** sono come in Outlook: le ore (08:00–18:00) a sinistra e la voce di
  ogni fascia alla sua ora e altezza reali (08:30–10:30 inizia alle otto e mezza, la Lunch break è
  alta 1,5 ore). Una voce con due fasce mostra un blocco per fascia. Le voci **Whole day** sono in
  una riga in alto, sopra le ore. Su uno schermo piccolo la pagina scorre di lato.
- Le voci allo stesso orario stanno **affiancate** e si dividono la larghezza (due: metà ciascuna,
  tre: un terzo ciascuna), mai una sopra l'altra. Con più di 4 si vedono le prime 3 e **+N more**
  apre l'elenco di tutte; cliccatene una per i dettagli. La riga Whole day funziona allo stesso
  modo.
- **Mese** mostra le prime voci di ogni giorno e "+N more" (apre il giorno).

- Ogni voce mostra il suo stato con colore, icona ed etichetta (la legenda sopra il calendario):
  - **Scheduled** (blu, icona calendario): pianificata, non ancora fatta.
  - **Updated** (verde, segno di spunta): fatta; resta sulla data pianificata. Un cliente
    impostato su Updated senza data pianificata ma con una data **Done on** compare in quel giorno
    e fascia, come "Updated (Done on)" (senza fascia: nella riga del giorno in alto).
  - **Overdue** (rosso, icona di avviso): il giorno pianificato è prima di oggi e il cliente non è
    ancora Updated.
- Filtri: **Person** (Everyone, Only mine, Scheduled not assigned, oppure una persona), cliente,
  vendor, stato del cliente (tutti e tre per default, oppure solo Scheduled, Updated o Overdue).
- **Scheduled not assigned**: nessuno è sulla fase Scheduled.
- Cliccate una voce per dettagli e note: per una Updated anche quando è stata segnata Updated e da
  chi, e il tempo di remediation (uno per la voce). Da lì gli utenti CVE possono fare **Change
  date**, **Mark as Updated** (chiede il tempo di remediation, non per i clienti Analysis only),
  **Cancel schedule** e aggiungere note. **Open
  the advisory** apre la sua pagina.

Il Calendar è una prova: c'è solo finché è attivo.

### Clienti e pagina del cliente {#clients}

**Clients** elenca i nostri clienti CVE con i loro contatti (il principale per primo, i primi 3 e
"+N more") e tecnologie. In alto ricerca, **Sort by** (Name A→Z / Z→A, Priority High→Low /
Low→High; i clienti senza priorità per ultimi) e righe per pagina; gli utenti CVE possono fare
**Add client**.

Cliccate un cliente per aprirne la pagina:

- **Contract information**: numero e tipo di contratto, priorità, canone annuo, inizio e fine.
- **Contacts**: nome, email, telefono. Un contatto ne richiede almeno uno (un'email deve sembrare
  tale). Il contatto principale è facoltativo: **Make primary** / **Remove primary** nei moduli
  Add ed Edit; al massimo uno.
- **Managed technologies** (vendor): per ogni vendor se facciamo **Analysis** e **Remediation**,
  la **SLA remediation** (ad esempio "CVSS > 9.0") e le note di rimedio. Solo i clienti con un
  vendor compaiono negli advisory di quel vendor.
- **Report** (subito prima di Recent related CVEs, chiuso; cliccate la freccia): lo stesso report
  della pagina [Reports](#reports) in modalità Client based, solo per questo cliente. Stesse scelte
  (date, Filter on, Filter by status, factors, charts, Columns), **Run report**, **Export PDF** ed
  **Export Excel**, e gli stessi numeri e file. **Open in Reports** apre la pagina Reports con
  questo cliente spuntato. Tutti possono usarlo; legge soltanto i dati.
- **Recent related CVEs**: ogni CVE degli advisory dei vendor del cliente, con se il cliente è
  coinvolto, il suo stato, le persone Review / Scheduled e l'ultima modifica. Ogni colonna ha un
  menu per ordinare e filtrare. Gli utenti CVE possono cambiare anche qui la scelta **Affected** /
  **Not affected** (come nella pagina dell'advisory) e lo stato.
- Gli utenti CVE possono fare **Edit client** e **Delete client** (entrambi chiedono conferma).

### Vendor {#vendors-page}

I vendor da cui raccogliamo. Cliccate **Manage vendor** per aprire la pagina di un vendor:

- i suoi **Products**, con una ricerca, **Monitoring ON / OFF** per prodotto e **Monitor all
  products** (utenti CVE);
- i **Clients** che hanno questo vendor, con Analysis, Remediation e le note di rimedio.

### Prodotti e monitoraggio {#products-page}

Tutti i prodotti raccolti e se li **monitoriamo**. Il monitoraggio decide cosa compare in Today's
CVEs, Last 7 days e "Monitoring products only".

- **Show**: All products, Monitoring (default), Not monitoring, **New products** (aggiunti dalla
  sincronizzazione mensile dei prodotti; partono con il monitoraggio spento, quindi
  controllateli).
- **Sort by** vendor, prodotto o prima i monitorati; ricerca; righe per pagina.
- L'interruttore **Monitor** per prodotto (utenti CVE).

### Reports {#reports}

Riepiloghi degli advisory e del lavoro sui clienti, come tabelle e grafici, esportabili in PDF o
Excel. Tutti possono usarli (CVE, Delivery, Control room); i report leggono soltanto i dati.
Apriteli dalla barra laterale o dal blocco **Reports** della dashboard (**Client based report** /
**Vendor based report**, con quella base già scelta).

1. Scegliete la base: **Client based** o **Vendor based**. All'apertura tutti i clienti (o vendor)
   sono spuntati: togliete la spunta a quelli che non volete. **All** spunta tutte le caselle (con
   una ricerca scritta, solo quelle mostrate); cliccandolo di nuovo, o con **None**, le spunte si
   tolgono. Il conteggio è sopra l'elenco (ad esempio **26 of 27 selected**). Il report usa
   esattamente quelli spuntati; senza nessuna spunta Run report e le esportazioni sono disattivati
   (**Select at least one**). Il risultato e l'intestazione del PDF / Excel dicono **All clients** /
   **All vendors** quando sono spuntati tutti, altrimenti i nomi scelti (più di 10: i primi 10 e
   "+N more").
2. Scegliete il **Date range** (Last 30 days, This month, Last month, This quarter, This year,
   oppure scrivete le date: Custom) e su cosa **filtra**:
   - **Advisory published date**: advisory pubblicati nel periodo, con tutto il loro lavoro.
   - **Date of the work**: lavoro fatto nel periodo (cambi di stato, tempi, date pianificate),
     qualunque sia la data dell'advisory. I tempi contano solo il lavoro nel periodo.
3. Spuntate i **Factors** (a gruppi: Advisories, Status, Time, Speed, People, Trend, Detail) e i
   **Charts** (torta: quote, barre: confronto). Spuntati all'inizio: Advisories per vendor, Time per
   client e Remediation (hours) per vendor (client based); Advisories per vendor e Remediation
   (hours) per vendor (vendor based). Advisory e CVE per cliente o per vendor sono nella
   tabella riassuntiva (nessun grafico per loro). Grafici per vendor (entrambe le basi; client
   based: i vendor dei clienti scelti):
   - **Remediation (hours) per vendor**: una barra per vendor, il tempo di remediation qui sotto.
   - **Total CVEs reported per vendor**: una torta, ogni fetta con il vendor e la sua quota (ad
     esempio "Fortinet 29%"). Le CVE del report: dei clienti / vendor scelti, nel periodo, dopo i
     filtri di stato.
   - **CVE trend**: per vendor una piccola barra per ogni mese del periodo (ogni mese con il suo
     colore, la legenda riporta i mesi) e una linea con il totale del vendor. Con **Advisory
     published date** una CVE conta nel mese di pubblicazione del suo advisory; con **Date of the
     work** nel mese del suo primo lavoro nel periodo.
   Le torte non mostrano i vendor con 0 (restano nelle tabelle).
4. Facoltativo, **Filter by status** (nessuna spunta in un gruppo = tutti):
   - **Advisory status** (New, Reviewing, Applicable, Not applicable, Completed): solo gli
     advisory con quello stato. Ad esempio solo **Completed**: tutto il report usa solo gli
     advisory Completed.
   - **Client status** (Not checked, Reviewing, Scheduled, Updated, Not affected): solo le CVE dei
     clienti con quello stato. Ad esempio solo **Updated**: solo le CVE Updated, con il loro tempo.
   I due gruppi si possono usare insieme. Il filtro compare sul risultato e nell'intestazione del
   PDF / Excel. All'apertura sono spuntati **Completed** e **Updated**; potete cambiarli come
   volete. **Clear** toglie tutte le spunte (= tutti gli stati), **Reset to default** rispunta
   Completed + Updated.
5. **Run report**: le tabelle (scorrono di lato; l'elenco di dettaglio mostra le prime 500 righe)
   e i grafici. **Export PDF** o **Export Excel** scarica lo stesso report (Excel: un foglio per
   tabella e grafici veri). Nulla resta sul server e nulla viene registrato: eseguire o esportare
   un report non compare in Recent Changes.
6. **Columns** (sopra la tabella riassuntiva e l'elenco di dettaglio): spuntate le colonne che
   volete vedere (**Select all** / **Select none**). La colonna del cliente o del vendor è sempre
   visibile. Togliendo la spunta la colonna sparisce subito, senza rilanciare il report, e
   l'esportazione PDF / Excel contiene solo le colonne spuntate, nello stesso ordine. Di default
   sono spuntate tutte; la scelta resta in questo browser per il prossimo report della stessa base
   (client based o vendor based). **Reset to default** mostra di nuovo tutte le colonne di quella
   tabella.
7. **Filtro vendor** (elenco di dettaglio client based): cliccate l'intestazione della colonna
   **Vendor** per scegliere i vendor (una casella ciascuno, **Select all** / **Unselect all**). Ad
   ogni nuovo report sono tutti spuntati. Togliendo la spunta a un vendor le sue righe spariscono
   subito, senza rilanciare il report; una piccola icona filtro nell'intestazione indica che
   alcuni vendor sono nascosti. L'elenco di dettaglio del PDF / Excel mostra poi solo i vendor
   spuntati. Tabelle riassuntive e grafici non cambiano.

I tempi:

- **Remediation**: l'unico tempo di remediation per cliente + advisory **più** il tempo di
  **advisory work** (la matita sulla pagina dell'advisory), che conta sempre come remediation.
  Clienti **Analysis only** (tipo di contratto Analisi): sempre 0. Vendor based: il tempo di
  advisory work di ogni advisory si somma al suo vendor. Client based: non è legato a un cliente,
  quindi viene diviso in parti uguali tra i clienti con remediation **Affected** per
  quell'advisory (ad esempio 3h con 3 clienti affected = 1h ciascuno, anche se ne scegliete uno
  solo; i clienti Analysis only non ne ricevono una parte). Se nessuno di questi clienti era
  Affected, non conta nei report per cliente (nei report per vendor sì). Con **Date of the work**
  conta quando è stato inserito. L'elenco di dettaglio (client based) mostra il tempo del cliente
  sulla sua prima riga CVE dell'advisory.
- **Done on**: un cliente con una data Done on conta come aggiornato in quella data (Published →
  Updated, per mese, la data Updated dell'elenco di dettaglio), e con **Date of the work** il suo
  aggiornamento e i suoi tempi contano in quella data, non nel giorno in cui sono stati inseriti.
- **Who worked on it** (per persona): il tempo è attribuito alla **persona assegnata**, non a chi ha
  cliccato. Il tempo di remediation va alla persona sullo stage **Scheduled** quando il cliente è
  stato impostato Updated; il tempo di analisi (2 h) alla persona sullo stage **Review** alla prima
  decisione. Se allora non era assegnato nessuno: l'assegnatario attuale di quello stage; se non c'è
  nemmeno quello: la persona che l'ha registrato. Il tempo di advisory work va alla persona che
  l'ha inserito. **Items handled** conta le voci attribuite a ciascuna persona. Gli **Status changes** restano a chi li ha fatti davvero.
- **Analysis**: 2 ore fisse per ogni cliente + advisory (mai per CVE) con almeno una CVE
  **Affected** (Reviewing, Scheduled o Updated), per ogni tipo di contratto (anche Analysis only).
  Not affected (a mano o automatico) e Not checked non contano mai.
- **Total**: remediation + analysis. (Non c'è più un factor separato "Advisory work time": fa
  parte della remediation.)

Nel vendor based, per vendor, un cliente conta come **affected** con almeno una CVE coinvolta,
**updated** quando tutte le sue CVE coinvolte sono Updated, **not affected** quando nessuna è
coinvolta e almeno una è segnata Not affected. Nei factor **Clients** sono tre caselle separate
(**Affected clients**, **Not affected clients**, **Updated clients**): ognuna aggiunge solo la
propria colonna, e le proprie barre nel grafico **Clients per vendor** (senza nessuna spunta il
grafico le mostra tutte e tre).

### Recent Changes {#recent-changes}

Cosa è stato modificato nell'app negli **ultimi 7 giorni** (le voci più vecchie vengono rimosse
ogni notte): ora, utente, azione, tipo, elemento e modifica. Filtrate per tipo (Workflow, Client
CVE, Clients, Products), per analista e per **CVE**. Le modifiche automatiche compaiono come **system** (un
advisory completato o riaperto da solo, prodotti aggiunti dalla sincronizzazione mensile). Per i
clienti si vede solo il fatto, mai dati contrattuali o note.

- **Ricerca per CVE**: scrivete un numero CVE (ad esempio CVE-2026-12345, o una parte come
  2026-12345; maiuscole o minuscole, gli spazi non contano) e premete Invio o **Apply**. Vedete le
  modifiche su quella CVE (stato del cliente, tempo impiegato, note) e sugli advisory che la
  contengono (stato, CVSS, severity, assegnazioni, Done on, date pianificate, prodotti, modifiche
  multiple). Funziona insieme agli altri filtri e cerca in tutti i 7 giorni, non solo nella pagina
  che vedete. Scrivete almeno 4 cifre. Se non trova nulla: "No changes for this CVE in the last 7
  days".
- Una modifica multipla è **una** sola riga ("Hanna set 85 advisories to Not applicable · 12 with
  client work not changed"), e il suo undo un'altra; si trovano sotto **Workflow**.
- I clienti segnati Not affected da un Not applicable non sono elencati uno per uno: basta la riga
  dell'advisory (ciascuno è nella cronologia dell'advisory).
- Anche segnare molte righe cliente in una volta nella pagina dell'advisory è **una** sola riga
  ("Hanna marked 540 rows of VMSA-2026-0007 as Not affected (9 clients, 27 changed from
  Affected)"), sotto **Client CVE**; ogni riga è nella cronologia dell'advisory.

### System Health {#system-health}

Se i processi automatici funzionano: raccolta, backup notturno, sincronizzazione mensile dei
prodotti e pulizia del registro di audit. In alto: **All systems OK** oppure **Problems found
(N)** con l'elenco. Il badge rosso accanto a System Health nella barra laterale mostra il numero di
problemi.

| Colore | Significato |
|---|---|
| **Verde** | OK: l'ultima esecuzione è riuscita. |
| **Giallo** (ambra) | Parziale: il vendor ha salvato ciò che poteva; la finestra successiva riprova. Di solito non serve fare nulla. |
| **Rosso** | Fallita o interrotta, oppure in ritardo (overdue: nessuna esecuzione riuscita in 24 ore, anche senza un errore registrato). Avvisate l'amministratore. |
| Blu | In esecuzione ora. |
| Grigio | Mai eseguita finora. |

Le note grigie accanto a un vendor spiegano un'esecuzione che non è un problema:

- **via CERT alerts (Broadcom blocked)** (VMware): il sito di Broadcom non era leggibile, ma gli
  avvisi CERT hanno coperto la finestra. Verde.
- **Details pending for N** (Fortinet): advisory salvati dal feed RSS mentre i loro dettagli non
  erano ancora scaricabili. Giallo (parziale) finché i dettagli arrivano; non in ritardo, perché il
  feed è stato letto.

Sezioni: **Next runs**, **Nightly backup**, **Monthly product sync**, **Audit log retention**,
**Vendors** (ultima esecuzione ed errore di ogni vendor) e **Collection windows** (le ultime 20;
cliccatene una per il risultato di ogni vendor). **Refresh** ricontrolla.

### Impostazioni {#settings}

- Il vostro nome utente e **Log out**.
- **Change password**: almeno 12 caratteri e diversa da quella attuale. Le vostre altre sessioni
  vengono chiuse.
- **Modalità chiara / scura**: il pulsante sole / luna in cima alla barra laterale. Finché non lo
  usate decide l'impostazione del vostro computer; la scelta viene ricordata in questo browser.

## 3. Stati e ruoli {#statuses}

| Stato | Riguarda | Significato | Impostato da |
|---|---|---|---|
| **New** | Advisory | Raccolto; nessuno l'ha ancora guardato. | il sistema |
| **Reviewing** | Advisory | Un analista sta verificando quali clienti riguarda. | analista |
| **Applicable** | Advisory | Riguarda almeno un cliente; il lavoro sui clienti è in corso. | analista |
| **Not applicable** | Advisory | Non riguarda nessun cliente. | analista (o il sistema, vedi [passo e](#not-applicable)) |
| **Completed** | Advisory | Ogni cliente coinvolto è Updated per ogni CVE. | automatico |
| **Reviewing** | Cliente + CVE | Il cliente è coinvolto e in verifica. Stato iniziale quando spuntate Affected. | analista |
| **Scheduled** | Cliente + CVE | L'aggiornamento è concordato e pianificato. | analista |
| **Updated** | Cliente + CVE | L'aggiornamento è installato (un tempo di remediation per cliente + advisory; nessuno per i clienti Analysis only). | analista |

Solo un cliente **coinvolto** (Affected) ha uno stato cliente. Per ogni cliente + CVE in un
advisory ci sono tre situazioni: **Affected** (con il suo stato), **Not affected** (verificato, con
chi e quando) oppure **non verificato**. Lo stato è per advisory: una CVE in due advisory ha in
ciascuno il proprio stato, tempo e nota. Nella pagina Workflow, in My Workspace e nella Review
Queue una voce (advisory + cliente) può essere anche **Not checked** (ancora nulla registrato) o
**Not affected**.

Un advisory Completed torna **Applicable** da solo quando compare un nuovo cliente o una nuova CVE
coinvolta, oppure un cliente non è più Updated.

**Chi può fare cosa**

| | CVE | Delivery | Control room |
|---|---|---|---|
| Vedere ogni pagina, advisory e cliente | ✓ | ✓ | ✓ |
| Cambiare stati (anche dagli elenchi), spuntare Affected, assegnare persone | ✓ | — | — |
| Inserire il tempo impiegato, pianificare aggiornamenti | ✓ | — | — |
| Modificare prodotti, CVSS, severità, note, clienti, monitoraggio | ✓ | — | — |
| Salvare ricerche | ✓ | — | — |
| Modificare molti advisory in una volta (Select), Undo | ✓ | — | — |
| Esportare l'elenco degli advisory in PDF | ✓ | ✓ | ✓ |
| Ricevere lavoro assegnato (My Workspace) | ✓ | ✓ | — |
| Cambiare la propria password, modalità chiara / scura | ✓ | ✓ | ✓ |

Gli utenti Delivery e Control room vedono il proprio ruolo come badge accanto al nome; per loro i
pulsanti di modifica sono nascosti o disattivati. **Control room** è per i responsabili della
control room: seguono il lavoro ma non compaiono mai negli elenchi Review / Scheduled e non hanno
My Workspace.

### Regole automatiche {#automatic-rules}

Cosa fa il sistema da solo (compare come **system** in Recent Changes, salvo dove indicato):

| Regola | Quando | Cosa succede |
|---|---|---|
| Completed | Ogni cliente coinvolto è Updated per ogni CVE | L'advisory diventa **Completed**. |
| Riaperto in Applicable | Un advisory Completed riceve un nuovo cliente o una nuova CVE coinvolta, oppure un cliente esce da Updated | Torna **Applicable**. |
| Chiusura automatica (interruttore, se attivo) | Un nuovo advisory il cui vendor non è usato da nessun cliente | **Not applicable** con una nota nella sua pagina (non in Recent Changes). Torna New quando un cliente acquisisce il vendor. |
| Pulizia del go-live | Una volta, prima del go-live: vecchi advisory New mai toccati | **Not applicable**. Un aggiornamento visibile del vendor lo riapre in **New** e riporta i suoi segni Not affected a "non verificato". |
| Not applicable → Not affected | Una **persona** imposta Not applicable (singolo o multiplo) | Le CVE non verificate dei clienti senza lavoro diventano **Not affected** (vedi [passo e](#not-applicable)); un altro stato le riporta indietro. Non compaiono una per una in Recent Changes. |
| Recent Changes | Ogni notte | Le voci più vecchie di 7 giorni vengono rimosse. La cronologia degli advisory resta. |

Un advisory che **una persona** ha impostato su Not applicable non si riapre mai da solo.

## 4. Domande frequenti {#faq}

### Perché questo advisory è in Today's CVEs? {#faq-todays-cves}

Perché oggi il nostro sistema **l'ha trovato** (New) o **ha visto una modifica visibile** (Updated),
e riguarda almeno un **prodotto monitorato**. Conta la data in cui il nostro sistema l'ha rilevato,
non la data di pubblicazione del vendor, quindi compare anche un vecchio advisory che il vendor ha
modificato oggi. Apritelo e guardate **Change history** per vedere cosa è cambiato.

### Perché un advisory si è riaperto? {#faq-reopened}

- **Completed → Applicable**: un cliente è stato segnato coinvolto per una delle sue CVE, oppure lo
  stato di un cliente è tornato indietro da Updated.
- **Not applicable → New**: l'aveva chiuso il sistema (pulizia del go-live, oppure nessun cliente
  aveva il vendor) e poi il vendor l'ha aggiornato, oppure un cliente ha acquisito quel vendor.

Guardate in [Recent Changes](#recent-changes): le modifiche automatiche compaiono come **system**
con il motivo. Un advisory impostato su Not applicable da una persona non si riapre mai da solo.
Vedi anche [Regole automatiche](#automatic-rules).

### Perché un cliente è Not affected se nessuno l'ha segnato? {#faq-auto-not-affected}

Qualcuno ha impostato l'advisory su **Not applicable**: ogni cliente senza lavoro su di esso riceve
allora Not affected sulle CVE non verificate, a nome di quella persona (oppure **by system (go-live
cleanup)** per la pulizia del go-live). Impostate l'advisory su un altro stato e quei segni tornano
"non verificati". Vedi [passo e](#not-applicable).

### Perché non riesco a salvare Updated? {#faq-updated}

- Dovete inserire il **tempo di remediation** (più di 0, al massimo 99h 59m) nella finestra: un
  tempo per il cliente sull'advisory. Il pulsante **Save** resta disattivato finché non è
  compilato. Eccezioni: un utente Delivery sullo stage Scheduled del cliente ("Assigned to
  Delivery: time optional"): Save funziona senza tempo; un cliente **Analysis only**: nessun
  tempo, solo la conferma "Mark as Updated?".
- Nelle pagine dell'advisory e del cliente il menu dello stato funziona solo quando il cliente è
  spuntato **Affected** per quella CVE.
- Gli utenti **Delivery** e **Control room** non possono cambiare stati.

### Cos'è l'avviso "unsaved changes"? {#faq-unsaved}

Se lasciate un modulo modificato senza salvare (link, Indietro, chiusura di una finestra), l'app
chiede "You have unsaved changes. Leave without saving?". **Stay** vi lascia sul modulo; **Leave
without saving** scarta le modifiche. Chiudendo la scheda o ricaricando compare l'avviso del
browser.

### Come si scrivono le date? {#faq-dates}

Le date sono sempre **gg-mm-aaaa** (con l'ora: gg-mm-aaaa HH:MM), qualunque sia la lingua del
browser. Potete scrivere `21-10-2026` (anche `21/10/2026`, `21.10.2026` o `21102026`) oppure
sceglierla dal calendario (le settimane iniziano di lunedì). Una data non valida mostra un
messaggio e non viene usata. Tutti gli orari sono in ora italiana.
