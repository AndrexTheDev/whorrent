# Recherche: die zwei letzten Grenzen der Anonymität

**Thema A** – Der Peer, der eine Anfrage beantwortet, erfährt heute die
Knotenidentität und die Adresse des Fragenden.
**Thema B** – Ein seederender Knoten hält den Klartext des Inhalts im
Arbeitsspeicher; ein Prozess-Dump enthält ihn.

Stand: 27. November 2026, Branch `arena/77f9321b-whorrent` (Basis `35907d4`).
Dieses Dokument ist eine **Entscheidungsvorlage**, keine Umsetzung: es sagt
für jedes Thema, was der Code heute tut, welcher Angreifer was sieht, welche
Wege es gibt, was jeder Weg kostet, welchen ich empfehle, wo genau im Code
er ansetzt, was README/ROADMAP danach ehrlicherweise behaupten dürfen und
wie man das Ergebnis prüft.

Alle Zeilenangaben beziehen sich auf den Stand dieses Branches. Wo ich etwas
**nicht** geprüft habe, steht es ausdrücklich dabei (siehe §5).

---

## 1. Kurzfassung

| | Problem A (Antwortpfad) | Problem B (Seed im Speicher) |
|---|---|---|
| **Ist-Zustand** | Der Mechanismus ist **fertig gebaut**, aber im Produkt **abgeschaltet**: `engine.rs` setzt `concealed_reply: false` und `allow_sender_disclosure: true`. Die Testsuite fährt ausschließlich den verratenden Pfad. | Der Klartext liegt als `SeedPayload` in `ProviderContent.data` – zusätzlich zu einer **zweiten, bereits vorhandenen Kopie** im blinded store auf der Platte. |
| **Kern der Lücke** | Kein Krypto-Problem, sondern Verdrahtung + fehlende Abdeckung + zwei echte Randbedingungen (Antwortgröße über die Box, Wahl der Box-Relais). | Kein Krypto-Problem: der Speicher hält, was die Platte längst verschlüsselt hat. Die Kopie ist **redundant**. |
| **Empfohlener Weg** | Box zum Standard machen (`concealed_reply: true` im Engine, `allow_sender_disclosure: false`), Antwort-Budget an `MAX_LETTER_BYTES` koppeln, Sammlung (Collection) ihrerseits über die Box führen, Relais-Wahl pinnen. | `ProviderContent.data` **abschaffen**: `publish` schreibt sofort in den Store und registriert einen `Seed`; Bedienung chunkweise aus `BlindedStore::get_chunk` wie beim Download-Seed. Speicher-Hygiene (`mlock`, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, `PR_SET_DUMPABLE`) nur als Defense-in-depth. |
| **Aufwand** | ca. 1 PR Verdrahtung + Tests, 1 PR Collection/Guards | ca. 1 PR Store-Umbau + 1 PR Streaming-Publish, 1 PR Härtung |
| **Was auch danach offen bleibt** | Der Betreiber des ersten Hops sieht die Adresse; die Box-Relais sehen, *dass* und *wann* jemand abholt; der Antwortende sieht weiterhin, *dass* gefragt wurde und *was*. | Root, `/proc/<pid>/mem`, Swap vor dem Locken, Allokator-/Serialisierungskopien, der Publish-Aufruf selbst, der Export. |

Beide Themen sind **keine** Forschungsprobleme mehr. Die Forschung liefert
für A nur die Alternativen, die man *nicht* gehen sollte (§2.4, A7), und für
B die Belege, dass Speicher-Hygiene allein nicht reicht (§3.4, B5).

---

## 2. Thema A – der Antwortende erfährt, wer fragt

### 2.1 Was der Code heute tut

Es gibt **zwei Wege nach Hause**, und beide existieren vollständig:

**Weg 1 – Reply Path (verratend), `node.rs:2687` `request_revealing`.**
Der Client baut einen Pfad aus `private_hops` zufälligen Relais, der **in
ihm selbst endet** (`build_reply_path`, `node.rs:1715`: `path.push(self.identity.info.clone())`).
Dieser Pfad reist im Request mit (`Message::Request{reply_path, …}`). Der
Antwortende liest ihn, sieht Knoten-ID und Adresse des Fragenden und schickt
die Antwort darüber zurück. Dokumentiert in `node.rs:1692` ff. Der Guard
`request_version` (`node.rs:2619`) verweigert den Request ganz, wenn weder
`allow_sender_disclosure` noch `concealed_reply` gesetzt ist.

**Weg 2 – Reply Box (verdeckt), `node.rs:2755` `request_concealed`.** Kein
Stub, sondern ein vollständiger Ablauf:

1. `build_reply_box` (`node.rs:1743`) zieht `MAX_BOX_RELAYS = 3` zufällige
   Relais (`node.rs:274`), **ausgeschlossen** sind die Hops des Hinwegs und
   das Directory, würfelt eine `box_id: [u8;32]` und erzeugt ein eigenes
   Schlüsselpaar für genau diese Box (`reply_key`).
2. Der Request geht mit **leerem** `reply_path` und gesetzter `reply_box`
   hinaus. Die beiden Wege sind exklusiv: ein Request mit beidem wird
   abgelehnt (`node.rs:3340` ff., Test
   `a_box_with_a_reply_path_is_refused`, `node.rs:6833`).
3. Der Antwortende ruft `leave_letter` (`node.rs:3458`): er baut die
   Antwortframes, versiegelt sie mit einem **ephemeren DH** gegen
   `reply_box.reply_key` (`seal_letter`, `node.rs:3559`) und schickt das
   `Message::Letter{box_id, body, expires_in}` an **ein** Relais der Box. Er
   hält danach „no node id, no address“ – so der eigene Doc-Kommentar.
4. Das Relais ruft `keep_letter` (`node.rs:3587`) und speichert den
   opaken Body; es kann ihn nicht lesen. Schranken: `MAX_LETTERBOXES = 256`
   (`node.rs:262`), `MAX_LETTER_BYTES = 1200 KiB` (`node.rs:268`),
   `MAX_BOX_LIFETIME_SECS = 600` (`node.rs:270`), effektiv
   `LETTER_TTL_MS = 120_000` (`node.rs:272`) – das Relais begrenzt die
   Lebensdauer **selbst**, nicht der Absender.
5. Der Client sammelt: `collect_from_box` (`node.rs:1790`) macht **4 Runden**
   (`rounds = 4`), jede Runde `sweep_box` (`node.rs:1825`) fragt die Relais
   der Reihe nach. Der geöffnete Brief (`open_letter`, `node.rs:1918`) wird
   entpackt (`open_and_deliver_letter`, `node.rs:1889`) und in den
   **normalen** Inbound-Pfad gegeben – dieselbe Dekodierung wie eine Antwort
   über den Reply Path.
6. `request_concealed` versucht das **dreimal**, mit jeweils **frischer Box**
   (frische Relais, frische `box_id`, frisches Schlüsselpaar).

Die Zähler existieren: `boxes_deposited`, `boxes_answered`, `boxes_dropped`,
`reply_paths_refused` (`node.rs:1252` ff., 1289, 1297, 1304).

**Und trotzdem ist der verratende Weg der aktive.** Die Gründe, exakt:

| # | Blocker | Stelle |
|---|---|---|
| 1 | Der Engine setzt `allow_sender_disclosure: true` und `concealed_reply: false`. Der Kommentar nennt als Grund: die Engine nutze nur eine simulierte In-Process-Overlay, deren Directory keine Box ausliefere; die Box sei „der Weg des nächsten Roadmap-Punkts“. | `engine.rs:1097–1112` |
| 2 | Jeder Test und jede QA-Simulation setzt `concealed_reply: false` – der verdeckte Pfad hat **null Abdeckung** in der Suite. | `sim.rs:374`, `tests/anonymity.rs:227`, `:521` |
| 3 | Keine Oberfläche (CLI, FFI, JNI, WASM, Settings) und kein README-Absatz macht die Wahl überhaupt sichtbar. | grep `concealed_reply`: nur die vier obigen Stellen |
| 4 | Zwei echte technische Randbedingungen, siehe A3/A4. | s. u. |

Bemerkenswert: `NodeConfig::default()` ist bereits korrekt – `allow_sender_disclosure: false`, `concealed_reply: false` (`node.rs:1381–1397`), ein Knoten, der nichts wählt, kann **gar nicht** fragen. Nur der Engine weicht davon ab.

### 2.2 Bedrohungsmodell: wer sieht was (Ist-Zustand)

| Beobachter | Was er heute sieht | Was er nach Thema A noch sieht |
|---|---|---|
| Antwortender Peer (Provider, Shard-Operator) | Knoten-ID **und** Adresse des Fragenden, aus dem `reply_path` im Request; damit Verkettung aller Anfragen desselben Clients | dass eine Anfrage ankam, wann, und **was** gefragt wurde (Content-ID, Chunk-Indizes, Beweis) |
| Relais des Hinwegs (Safety + Private Route) | nur den nächsten Hop | unverändert |
| Relais der Box | (heute nicht im Spiel) | dass ein Client um Zeitpunkt T eine Antwort aus Box X abholt; die Adresse des Clients, weil die Sammlung als **einhopfiger** Request direkt an das Relais geht (`hops_to_node`, `node.rs:2514`) |
| Betreiber des ersten Hops / lokales Netz | Adresse des Clients | unverändert (Thema A hilft hier nicht) |
| Directory | dass jemand eine Route zu Content C will | unverändert |
| Alle Knoten gemeinsam (globaler Passiv-Abohrer) | Timing-/Volumen-Korrelation | unverändert, nur teurer (zwei Austausche statt einem) |

Wichtig für die Ehrlichkeit: Thema A ist **Sender-Anonymität gegenüber dem
Antwortenden**, nicht Anonymität gegenüber dem Netz. Der Satz „der Peer, der
antwortet, liest die Identität und die Adresse des Clients“ steht heute in
README (Limitierung 21, ~L1357) und wird vom Checker als Pflichtfact
verlangt (`REQUIRED_FACTS`, „the peer that answers“, `scripts/check-anonymity-claims.py`).

### 2.3 Die Lücke, präzise formuliert

> Die Antwort kann heute anonym zurückgehen; der Client nutzt den Weg nur
> nicht, und die zwei Wege sind nicht für den *Datenverkehr* ausgelegt.

Die zwei Randbedingungen, die A1 allein nicht löst:

**A3 – Antwortgröße.** Ein Brief ist auf `MAX_LETTER_BYTES = 1200 KiB`
begrenzt (`node.rs:268`, geprüft in `seal_letter`, `:3562`, und in
`keep_letter`, `:3597`). Eine Chunk-Antwort darf aber `MAX_BATCH_BYTES =
2 MiB` groß werden (`node.rs:173`) – `serve_chunk_batch` füllt bis zu
`MAX_CHUNK_BATCH = 16` Chunks (`node.rs:159`). Mit dem heute publizierten
Chunk von 64 KiB (`engine.rs:1901`: `DEFAULT_CHUNK_SIZE.min(POOL_BLOCK_SIZE)`)
sind 16 Chunks ≈ 1 MiB plus Rahmen – **knapp unter** der Grenze, aber ohne
Reserve, und für Inhalte mit größerem Chunk (256 KiB, `torrent.rs:35`) reißt
sie sofort. Praktisch heißt das: der Client muss im verdeckten Modus sein
Batch-Budget an das Brief-Budget koppeln, sonst scheitert der Transfer mit
„the answer is too large for a reply box“.

**A4 – die Wahl der Box-Relais.** `build_reply_box` zieht die Relais aus der
eigenen Routing-Tabelle, pro Request neu. Das ist gut gegen Verkettung über
die Box, aber es bedeutet: **jedes** Relais, das oft genug gezogen wird,
sieht viele Sammlungen eines Clients und kann sie über die Adresse
verketten. Es gibt heute keine „Guard“-Bindung wie bei Tor (wenige, stabile
Eingangsknoten). Ohne sie ist die Adresse des Clients gegenüber einem
zufällig gezogenen Relais zwar nicht *zuordenbar*, aber *wiedererkennbar*.

### 2.4 Optionen für Thema A

#### A1 – Engine auf die Box umstellen (Direktfix)

`engine.rs` setzt `concealed_reply: true`, `allow_sender_disclosure: false`.
Der Node-Default bleibt, wie er ist (nichts wählen ⇒ nichts fragen).

* **Kosten:** ein Bit. Zwei Austausche pro Request statt einem (Request +
  Sammlung), plus bis zu 3 Versuche × 4 Runden × 3 Relais = im schlechtesten
  Fall 36 Sammlungs-Requests – nur im Fehlerfall, im Normalfall ein
  Request + eine Sammlung.
* **Risiko:** Jeder Test, der heute `concealed_reply: false` setzt, muss
  bewusst entscheiden. Die QA-Szenarien zählen Pakete *eines* Reply Path
  (`scenario_packet_count`, `scenario_reply_path_to_a_stranger`); sie
  brauchen eine begründete Ausnahme oder eine Umrechnung.
* **Nebenbefund:** `request_version` fällt **nicht** auf den verratenden Weg
  zurück, wenn die Box scheitert. Das ist die richtige Voreinstellung
  („fail closed“), muss aber explizit entschieden und im README benannt
  werden – sonst wirkt ein Transfer-Abbruch wie ein Fehler statt wie eine
  Schutzentscheidung.
* **Urteil: ja, erster Schritt.** Es ist die einzige Änderung, die die
  README-Aussage über den antwortenden Peer tatsächlich einlöst.

#### A2 – Fallback-Politik (Box vs. verratend)

Drei Varianten:

| Variante | Verhalten | Bewertung |
|---|---|---|
| *fail closed* (heute) | Box scheitert ⇒ Transfer scheitert mit Grund | sicher, aber ein einzelner toter Relais-Satz kostet den Transfer; 3 Boxen mildern das |
| *explizites Opt-in* | Operator setzt `allow_sender_disclosure: true` zusätzlich; dann Fallback | ehrlich, weil die Entscheidung sichtbar bleibt; empfohlen als **einzige** Fallback-Form |
| *automatisch* | Client fällt still zurück, wenn die Box nicht antwortet | **abzulehnen**: der Nutzer glaubt an Anonymität, die gerade nicht gilt – genau der Fehler, den der Checker im Projekt verhindern soll |

**Empfehlung:** *fail closed* als Standard, Opt-in als bewusste
Betreiberentscheidung. Kein stiller Fallback. Zusätzlich: ein Zähler
`boxes_fallback` = 0, damit man das im Feld nachweisen kann.

#### A3 – Antwort-Budget über die Box

Zwei Bauformen:

1. **Client drosselt** (empfohlen): im verdeckten Modus `extra`-Chunks so
   begrenzen, dass die kodierte Antwort unter einem Brief-Budget bleibt
   (z. B. 768 KiB statt 2 MiB). Der Server muss nichts wissen. Kosten:
   mehr Runden pro Transfer (Faktor ~2 bei 64-KiB-Chunks, ~1,3 bei
   256 KiB, wenn man 3 statt 16 Chunks bündelt), also mehr Latenz und mehr
   Frames – und damit mehr Oberfläche für den Volumen-Angreifer aus §2.4
   von Roadmap 2.4.
2. **Protokoll erweitert das Brief-Budget** auf `MAX_BATCH_BYTES + Rahmen`.
   Kosten: ein Relais muss bis 2 MiB pro Brief halten, `MAX_LETTERBOXES`
   × 2 MiB = 512 MiB Spitzenlast pro Relais – inakzeptabel ohne eigene
   Quote. Nur mit einem *Byte*-Budget pro Relais (nicht nur Box-Zahl)
   vertretbar.

**Empfehlung:** (1), und zwar als benannte Konstante
`CONCEALED_BATCH_BYTES`, die `serve_chunk_batch`-Aufrufer und
`request_concealed` gemeinsam lesen. Ein Test, der die Grenze *überschreitet*
und die erwartete Ablehnung prüft, gehört dazu.

#### A4 – Relais-Wahl härten (Guards)

| Variante | Wirkung | Kosten |
|---|---|---|
| zufällig pro Request (heute) | keine Verkettung über die Box, aber Wiedererkennung durch ein häufig gezogenes Relais | – |
| **kleines, stabiles Guard-Set** (2–3 von N, per Zufall einmal gewählt, lange behalten) | ein Angreifer muss ein Guard werden, nicht irgendein Relais; Verkettung passiert dann bei genau diesem Guard | Guard-Kompromittierung ist dauerhaft; „guard rotation“ nötig |
| Guard + zufälliger zweiter Hop (Hybrid) | Kompromittierung eines Guards allein genügt nicht | mehr Konfiguration, mehr Testfälle |
| Mehr Relais pro Box (heute 3) | Verfügbarkeit | mehr Beobachter, mehr Kosten |

**Empfehlung:** Guard-Set **nach** A1/A3 und **nur**, wenn Thema „erster Hop“
(Roadmap 1.9) angegangen wird – dort ist dieselbe Struktur nötig. Vorher
wäre es eine zweite, ungetestete Baustelle.

#### A5 – Die Sammlung selbst anonymisieren

Heute fragt `sweep_box` das Relais **direkt** (`hops_to_node` ⇒ ein Hop).
Das Relais sieht also die Adresse des Clients. Das ist bewusst so
kommentiert („they learn the reply path of the collection and not what is
collected“), aber es ist eine Adress-Offenlegung gegenüber einem *vom Client
gewählten* Knoten.

Bauform: den `CollectLetter`-Request über denselben Mechanismus schicken,
den er sammelt – also `RequestPayload::CollectLetter` selbst mit einer Box
(oder wenigstens über einen Safety-Hop). Kosten: die Sammlung wird teurer
und fehleranfälliger (eine Box, die eine Box abholt), die Latenz steigt,
die Abbruchbedingungen vervielfachen sich (`rounds=4` × `attempts=3`).
Nutzen: begrenzt – der Client hat das Relais selbst gewählt; gegen den
*Betreiber des Relais* hilft es, gegen den ersten Hop nicht.

**Empfehlung:** als **zweite Stufe** hinter einem Schalter, nicht im ersten
PR. Zuerst ehrlich dokumentieren, dann bauen.

#### A6 – Sammlung verwischen (Cover und Verzögerung)

Gegen „das Relais sieht, wann abgeholt wird“ und gegen „der Antwortende
sieht, wann ein Brief ankommt“:

* Sammlung um eine zufällige Wartezeit versetzen (Jitter) – der Brief lebt
  120 s, das Fenster ist da.
* Leer-Sammlungen (Cover-Collects) auf Boxen, die es nicht gibt; kostet
  Bandbreite, verwässert aber das Muster.
* Vorab-Depot mehrerer Boxen und spätere Sammlung.

**Empfehlung:** Jitter ist billig und gehört zu A1 dazu (eine Zeile in
`sweep_box`, deterministisch testbar über den Simulator-Takt). Cover-Collects
sind ein eigener Roadmap-Punkt (neben 2.4), nicht Teil dieses Fixes.

#### A7 – Was die Forschung anbietet und warum es hier nicht passt

* **PIR (Private Information Retrieval)** löst ein *anderes* Problem: es
  verbirgt den **Index** einer Abfrage, nie die **Identität**. Der
  antwortende Server sieht weiterhin Adresse, Zeitpunkt und Volumen. Für
  Thema A ist PIR also kein Werkzeug; für die Index-Suche (Roadmap 1.6) ist
  es das richtige und dort schon im Einsatz (Split-PIR über zwei Shards).
  Kostenpunkt, falls jemand „PIR als Antwort auf A“ vorschlägt: zwei Server
  liefern informationstheoretische Blindheit bei ~10 GB/s/Kern, ein Server
  nur *computational* (LWE/Hints), und ohne Preprocessing ist der
  Serveraufwand Ω(n) pro Abfrage (Beimel–Ishai–Malkin); Hint-Schemata
  gehorchen C·T ≥ Ω(n) (Corrigan-Gibbs–Kogan). Für einen Client, der einen
  Chunk will, ist das die falsche Achse.
* **Onion-Service-Rendezvous (Tor-Modell):** beide Seiten bauen einen Kreis
  nach außen zu einem Treffpunkt; keiner lernt die IP des anderen. Das ist
  konzeptionell **genau** das, was die Reply Box im Overlay tut – nur mit
  dem Unterschied, dass Tor den Treffpunkt aus einem verteilten Verzeichnis
  bezieht und 6 Relais braucht. Die Box ist die overlay-interne, billigere
  Variante; ein Wechsel auf Tor würde die Produktzusage („ein Netz“)
  brechen.
* **SURB / Nym:** der Replier hängt die Antwort an einen vorbereiteten
  Header, kann die Route nicht lesen, und Antwortpakete sind von
  Vorwärtspaketen ununterscheidbar; **jedes** Antwortfragment verbraucht
  einen SURB (daher MultiSURBs), Gültigkeit hängt an der Key-Rotation
  (~25 h), und der bekannte „SURB hoarding“-Angriff setzt einen aktiv
  zielenden Angreifer voraus. Für die Box bedeutet das: die Idee
  „Einweg-Antwortkanal, vom Empfänger vorbereitet“ ist genau richtig; das,
  was uns fehlt, ist nur die **Wiederverwendung** (ein SURB-Pool) – und die
  wäre für Metadaten-Verkettung *schädlich*, weil sie den Kanal
  wiedererkennbar macht. Also: Box bleibt Box, kein SURB-Pool.
* **Eine externe Anonymisierungsschicht** (Tor/Nym als Transport) würde
  Thema A und den ersten Hop (1.9) auf einen Schlag lösen – aber sie
  importiert ein fremdes Netz, einen fremden Bedrohungsbaum und eine
  Abhängigkeit, die das Projekt bewusst nicht hat. Als *dokumentierte
  Option* nennen, nicht bauen.

### 2.5 Empfehlung für Thema A (gestaffelt)

1. **A1 + A3 + A6-Jitter** in einem PR: Engine auf die Box, Client drosselt
   das Batch-Budget, Sammlung jittert. Ergebnis: die README-Aussage
   „der antwortende Peer liest Identität und Adresse“ wird zu „er liest ein
   Rendezvous“.
2. **A2** als Entscheidung im selben PR festschreiben: *fail closed*, kein
   stiller Fallback, Zähler für den Opt-in.
3. **A4 (Guards)** zusammen mit Roadmap 1.9, nicht vorher.
4. **A5 (Sammlung über die Box)** danach, hinter einem Schalter, mit eigener
   Abwägung im Roadmap-Text.

### 2.6 Konkrete Eingriffspunkte

| Datei / Funktion | Änderung |
|---|---|
| `engine.rs:1097–1112` (`NodeConfig`-Literal) | `allow_sender_disclosure: false`, `concealed_reply: true`; Kommentar ersetzen: nicht „nächster Roadmap-Punkt“, sondern „der verdeckte Weg ist der Weg dieses Clients; der verratende ist Opt-in des Betreibers“ |
| `engine.rs:2999–3030` (`pump_transfers`, `extra`-Aufbau) | `extra` unter `CONCEALED_BATCH_BYTES` halten, wenn der Knoten verdeckt fragt |
| `engine.rs:2640` (`resolve_descriptor_inner`, Descriptor-Request) | unverändert – ein Descriptor passt immer in einen Brief; prüfen, dass `blob` < Budget bleibt (heute ja) |
| `discovery.rs:1979` (`OverlayShard::query`) | entscheiden: BlindQuery über die Box? (A5) – heute `node.request`, also verratend; mindestens im README benennen |
| `node.rs:1825–1850` (`sweep_box`) | Jitter vor der Sammlung; optional Sammlung über einen Hop (A5) |
| `node.rs:1743` (`build_reply_box`) | Guard-Set einsetzen (A4), `random_hops` durch `guarded_hops` ersetzen |
| `node.rs:2755` (`request_concealed`) | Zähler `boxes_fallback`; Fehlertext, der *sagt*, dass der Transfer wegen der Anonymitätsentscheidung abgebrochen wurde |
| `node.rs:268` / `:173` | `CONCEALED_BATCH_BYTES` neben `MAX_LETTER_BYTES`/`MAX_BATCH_BYTES` definieren, mit der Beziehung im Doc-Kommentar |
| `sim.rs:374`, `tests/anonymity.rs:227`, `:521` | begründete Ausnahme **oder** Umstellung; jede Ausnahme braucht einen Kommentar, warum der Test den verratenden Weg braucht |

### 2.7 Was README und ROADMAP danach sagen dürfen – und was nicht

**Heute (Limitierung 21, README ~L1357 ff.):** „The peer that answers a
request learned who is talking to it — and no longer has to.“ Das ist
korrekt, aber es beschreibt eine Fähigkeit, nicht das Verhalten des
Produkts. Nach A1 muss daraus eine Verhaltensaussage werden:

> Der Client dieses Projekts fragt über eine Reply Box. Der Peer, der
> antwortet, liest ein Rendezvous: drei Relais, eine zufällige Kennung und
> einen Schlüssel, der nur für diese eine Anfrage existiert. Er liest keine
> Knoten-ID und keine Adresse. Der verratende Weg existiert weiter, ist aber
> ausdrücklich Opt-in des Betreibers (`allow_sender_disclosure`), und der
> Client fällt nicht stillschweigend darauf zurück.

Und **was ausdrücklich stehen bleiben muss**, weil es wahr bleibt:

* Die Box-Relais erfahren, *dass* ein Client zu Zeitpunkt T eine Antwort
  abholt, und – solange A5 nicht gebaut ist – auch seine Adresse. Sie
  erfahren nicht, was der Brief enthält.
* Der Antwortende erfährt weiterhin, *dass* gefragt wurde und *was*.
* Der Betreiber des ersten Hops sieht die Adresse (1.9, unverändert).
* Eine Anfrage mit Box kostet zwei Austausche.

**Checker-Konsequenzen** (`scripts/check-anonymity-claims.py`):

* `REQUIRED_FACTS["README.md"]` enthält „the peer that answers“ – der Satz
  muss bleiben, nur seine Aussage dreht sich („reads a rendezvous“ statt
  „reads the identity and the address“).
* `REQUIRED_OBSERVERS` für `web/landing.html`, `web/index.html`,
  `PrivacyScreen.kt` verlangen „the peer that answers“ – dieselbe Drehung.
* `REQUIRED_OVERLAY_DISCOVERY` verlangt „the blind query travels“ – wenn A5
  nicht gebaut wird, muss der Satz weiter sagen, dass die Blind-Query zwar
  durch das Overlay reist, der Shard aber die Identität des Clients liest.
* Neu aufzunehmen wäre ein Pflichtfact „a reply box“ bzw. „does not fall
  back“, damit ein späterer Refactor die Eigenschaft nicht still entfernt.
* **Achtung:** `check-anonymity-claims.py` prüft `TEXT_FILES` und die
  Quellen, **nicht** `docs/`. Dieses Dokument ist also checker-neutral; die
  Sätze, die zählen, müssen in README/ROADMAP/Web/Android landen.

**Roadmap:** 1.10 ist als „closed“ markiert. Nach A1 ist es *wirklich*
geschlossen (Verhalten), nicht nur „verfügbar“. Der Text „The in-process
simulated engine and the simulated QA keep the revealing path, because their
directory does not serve boxes“ (`ROADMAP.md`, §1.10, „What it does not
cover“) muss ersetzt werden – dieser Satz ist die letzte Ausrede, und sie
fällt weg.

### 2.8 Wie man es prüft

**Simulationsszenario** (`sim.rs`, neue `scenario_concealed_reply`):

1. Overlay mit Directory, 2 Shards, Provider, 4 Relais; Client mit
   `concealed_reply: true`.
2. Client holt einen Chunk. Gemessen wird:
   * **kein** Paket vom Client an den Provider (Netzwerk-Log, wie in
     `scenario_receiver_of_a_route`, `sim.rs:1754` gerechnet wird);
   * der Provider sendet genau ein Paket, und es geht an ein Relais der Box;
   * die Antwort kommt an, und der Chunk stimmt (Hash gegen Plan);
   * Anzahl der Austausche = 2 (Request, Sammlung) im Erfolgsfall;
   * **nach** dem Transfer: kein Brief mehr im Relais (`reply_box`-Zähler
     `boxes_dropped` bzw. TTL), d. h. die Box ist vergänglich.
3. Gegenprobe: derselbe Ablauf mit `concealed_reply: false` zeigt den
   Unterschied in derselben Metrik (Muster:
   `the_answer_of_a_peer_carries_the_identity_of_the_sender` neben
   `the_answer_of_a_request_with_a_box_names_a_rendezvous_and_not_the_sender`,
   `node.rs:6157`).
4. Negativfall: Knoten mit *nur* `concealed_reply` gegen einen Peer der
   ersten Wire-Version ⇒ Ablehnung mit Grund, kein stiller Fallback.

**Unit-Regressionen:**

| Name (Vorschlag) | Prüft |
|---|---|
| `engine::tests::the_engine_asks_with_a_box` | `NodeConfig` des Engine hat `concealed_reply: true`, `allow_sender_disclosure: false` – der Test, der einen Rückfall verhindert |
| `engine::tests::a_batch_over_a_box_stays_within_the_letter_budget` | `extra`-Aufbau respektiert `CONCEALED_BATCH_BYTES`; die kodierte Antwort passt in `MAX_LETTER_BYTES` |
| `node::tests::a_letter_that_is_too_large_is_refused_with_a_reason` | Grenzfall 1200 KiB ± 1 (existiert teilweise über `seal_letter`) |
| `node::tests::the_collection_of_a_box_is_delayed_by_the_jitter` | Jitter wirkt, Antwort kommt trotzdem (deterministisch über den Sim-Takt) |
| `anonymity::tests::the_blind_query_travels_through_the_overlay` (erweitert) | bei `concealed_reply: true` liest der Shard **keine** Identität mehr; die Aussage des Tests wird schärfer, nicht nur „immediate source ist ein Relay“ |
| `node::tests::a_failed_box_does_not_fall_back_to_the_revealing_path` | fail-closed-Verhalten |
| `node::tests::the_guard_set_of_a_box_is_stable` | (nur mit A4) Guards wechseln nicht pro Request |

**Nicht beweisbar und deshalb zu benennen:** dass ein globaler Beobachter
Request und Sammlung nicht korreliert. Das ist eine
Timing-/Volumen-Eigenschaft, kein Testfall.

### 2.9 Restrisiko nach dem Fix

1. Erster Hop / lokales Netz: unverändert.
2. Box-Relais: sehen Client-Adresse und Sammlungszeitpunkt (solange A5
   fehlt); ein bösartiges Relais kann den Brief verwerfen (Verfügbarkeit,
   nicht Vertraulichkeit – der Client versucht es bei den anderen Relais
   und mit einer frischen Box).
3. Der Antwortende sieht weiterhin den Inhalt der Frage.
4. Wiederholte Anfragen desselben Clients an denselben Provider sind über
   den Inhalt korrelierbar (das ist die Chunk-Folge des Transfers, nicht die
   Identität).
5. Ein Angreifer, der *sowohl* den Hinweg als *auch* die Box-Relais
   beobachtet, kann korrelieren – das ist die klassische Grenze jedes
   Onion-Schemas und im README als solche zu nennen.

---

## 3. Thema B – der Klartext eines Seeds im Speicher

### 3.1 Was der Code heute tut

`SeedPayload` (`engine.rs:728`) ist ein `Vec<u8>` mit Wipe-on-Drop
(`engine.rs:770`), das `Vec<u8>::as_mut_slice().zeroize()` benutzt – korrekt,
denn `Vec::zeroize()` würde nur leeren, nicht überschreiben. Es gibt
`as_slice`, `slice(start,end)` (eine **Kopie** mit eigenem Guard) und `take`
für den einen Pfad, der ohne Kopie auskommen muss. `Debug` druckt nur die
Länge (`engine.rs:788`), damit kein Klartext in eine Logzeile gerät.

Gehalten wird der Klartext in `ProviderContent.data: SeedPayload`
(`engine.rs:807`), und zwar an **zwei** Stellen im Lebenszyklus:

* `Engine::publish` – `data: SeedPayload::new(data.to_vec())`
  (`engine.rs:1966`); der Aufrufer-Buffer ist zusätzlich in ein
  `Zeroizing` gewickelt (`engine.rs:1889`).
* die Demo-Katalogisierung – 96 KiB pro Titel, eines davon als
  `ProviderContent` (`engine.rs:3739`, erzeugt in `build_demo_shard`,
  `engine.rs:3690` ff.).

Ausgeliefert wird daraus in `SeederHandler::handle` →
`serve_chunk_batch(..., content.data.as_slice(), ...)` (`engine.rs:4097–4110`),
und `serve_chunk_batch` (`node.rs:1125`) schneidet die Bereiche per
`data[start..end].to_vec()` heraus (`node.rs:1184`) – bis zu
`MAX_CHUNK_BATCH=16` Chunks bzw. `MAX_BATCH_BYTES=2 MiB` pro Antwort.

**Der entscheidende Befund:** der Klartext ist an dieser Stelle
**redundant**. Der blinded store hält bereits jeden Chunk:

* `adopt_own_content` (`engine.rs:2447–2526`) schreibt für jede Chunk des
  Deskriptors `store.put_chunk(...)` und `store.append_chunk_entry(...)`
  (`engine.rs:2499–2500`), nach Hash-Prüfung gegen den Plan.
* Der Download-Seed (`SeedHandler`, `engine.rs:4168`) liest ausschließlich
  aus dem Store: `store.load_descriptor` (`:4247`) + `store.get_chunk`
  (`:4247`) mit `Zeroizing<Vec<u8>>` und Hash-Prüfung gegen den Plan.
* `BlindedStore::get_chunk` (`storage.rs:810`) liest **drei** Dateien
  (Block + zwei Maskenblöcke), leitet den Keystream aus dem Inhaltsschlüssel
  ab (`chunk_keystream`, `storage.rs:498`) und liefert **einen** Klartext-
  `Vec` pro Chunk, dessen überstehender Rest gewischt und abgeschnitten wird
  (`wipe_chunk_tail`).

Es gibt also schon zwei Wege, denselben Inhalt zu bedienen – den
speicherintensiven (`data`) und den plattenbasierten (Store). Der zweite ist
der, den ein Client nach einem Download ohnehin nimmt.

Zwei Kopplungen muss man kennen, bevor man `data` streicht:

* `adopt_own_content` setzt einen **Transfer-Eintrag** in `self.torrents`
  voraus (`engine.rs:2450` sucht `item.status.id == id`) und wird nur aus
  `resolve_descriptor_inner` gerufen (`engine.rs:2538`). Ein reiner
  `publish`-Aufruf schreibt also **nicht** in den Store – der Inhalt landet
  dort erst, wenn der Nutzer den Magnet-Link auch auflöst.
* Der Seeder-Handler bedient eine publizierte Content über den
  `content`-Zweig (`engine.rs:4012` ff.), den Store-Zweig nur, wenn
  `seed_for`/`seed_for_descriptor` einen `Seed` in `self.seeds` findet
  (`engine.rs:3954`, `:3972`). `record_seed` (`engine.rs:1578`) wird heute
  nur aus `make_pending_offers` (`engine.rs:1602`) gerufen, nicht aus
  `publish`.

Daraus folgt: **`publish` muss selbst in den Store schreiben und einen
`Seed` registrieren**, sonst verliert der Publisher seine Dienstfähigkeit,
sobald `data` weg ist.

### 3.2 Bedrohungsmodell: wer den Klartext sieht

| Kanal | Heute | Nach B1/B2 |
|---|---|---|
| Prozess-Dump (`coredump`, `gcore`, SIGSEGV-Handler) | ganze Datei im Klartext | kein Klartext (außer dem Chunk, der gerade bedient wird, ≤ Batch-Budget) |
| `/proc/<pid>/mem`, `ptrace` durch **root** | ganze Datei | dasselbe Fenster, aber pro Chunk statt pro Inhalt |
| Swap | ganze Datei, sobald ausgelagert | nur das Chunk-Fenster, wenn nicht gelockt |
| Fork/Kindprozess | Kopie im Kind | `MADV_WIPEONFORK` verhindert es |
| Page-Cache der Store-Dateien | (Ciphertext) | Ciphertext – **Bonus**: der Klartext kommt gar nicht mehr in den Page-Cache |
| Export-Datei | Klartext auf Platte | unverändert (dokumentiert, `write_export`, `engine.rs:3629`) |
| Publish-Aufruf (FFI/JNI/WASM) | ganzer Inhalt im Aufrufer | unverändert – der Aufrufer liefert ein `Vec<u8>`/`ByteArray` |

Der wichtigste Satz für die Ehrlichkeit: **kein Wipe und kein `mlock`
verhindert, dass root den Prozess liest.** Nur „der Klartext ist nicht da“
hilft – und genau das ist bei einem Seed möglich, weil die Daten schon
verschlüsselt auf der Platte liegen.

### 3.3 Optionen für Thema B

#### B1 – Den Seed aus dem Store bedienen, `ProviderContent.data` abschaffen

Der published/demo Content wird wie ein Download-Seed behandelt: Plan aus
dem Deskriptor, Chunks aus `store.get_chunk`, Prüfung gegen `chunk.hash`,
Antwort bauen, Klartext wischen.

* **Kosten pro Chunk (gemessen an der Struktur, nicht am Benchmark):**
  3 Datei-Reads (Block + 2 × 64 KiB Maske, `POOL_BLOCK_SIZE`,
  `storage.rs:45`), ein Keystream über `hmac_sha3_512` **pro 64 Byte**
  (`storage.rs:509–517`, `append_keystream_block`) – bei 64 KiB Chunk sind
  das 1024 HMAC-Aufrufe, also ~2048 SHA3-512-Kompressionen – plus
  `sha3_512` über den Chunk zur Prüfung. Für ein 64-KiB-Chunk also grob
  3× Speicher-I/O und ~2× Hash-Arbeit gegenüber heute (heute: Kopie +
  ein Hash).
* **Der Keystream ist formatgebunden.** Der Test
  `storage::tests::chunk_keystream_keeps_its_format_without_growing_past_the_target`
  (`storage.rs:1388`) pinnt die Bytes; man darf die *Berechnung* nicht
  ändern, nur die Reihenfolge/Cache. Also kein „ein Squeeze statt 1024
  HMACs“, ohne das Format zu brechen (Roadmap 1.11 ist der Ort dafür).
* **Milderung:** Batch-Budget senken (weniger Chunks pro Antwort ⇒ weniger
  gleichzeitiger Klartext und weniger Peak-CPU), oder einen
  Keystream-Block-Cache pro (Content, Chunk) für die Dauer einer Antwort –
  Achtung: der Cache *ist* wieder Klartext-äquivalentes Material, also nur
  innerhalb eines Requests halten und wischen.
* **Urteil: ja, das ist der Kern von B.** Es ist die einzige Änderung, die
  die Aussage „ein Prozess-Dump eines Seeders enthält den Inhalt“ wirklich
  falsch macht.

#### B2 – `publish` schreibt sofort in den Store (und registriert den Seed)

Nötig, damit B1 den Publisher nicht lahmlegt: nach `store_descriptor`
(`engine.rs:2752` als Muster) je Chunk `put_chunk` + `append_chunk_entry`,
dann `record_seed(...)` und `self.seeds`-Eintrag, dann `data` fallenlassen.

* **Kosten:** `publish` dauert jetzt so lange wie ein Store-Schreiben des
  ganzen Inhalts (linear, mit Hash pro Chunk) und braucht Plattenplatz
  zusätzlich zum Aufrufer-Buffer – der Inhalt liegt danach **zweimal** auf
  der Platte, wenn der Aufrufer ihn auch als Datei hat. Für die Demo
  irrelevant (96 KiB), für 1-GB-Torrents real.
* **Nebeneffekt (positiv):** `withdraw` und Neustart werden einfacher, weil
  der Zustand eines publizierten Inhalts dann derselbe ist wie der eines
  heruntergeladenen (Store + Deskriptor + Journal).
* **Nebeneffekt (Achtung):** `adopt_own_content` wird für publizierte
  Inhalte überflüssig bzw. muss idempotent bleiben (es schreibt Chunks neu
  und ersetzt Journal-Einträge, `load_chunk_entries` behält den letzten,
  `storage.rs:1089` ff.).

#### B3 – Chunk-Journal-Index im Speicher

`SeedHandler` ruft heute pro Request `load_descriptor` und sucht die
`ChunkEntry` linear. Für einen Inhalt mit 16 384 Chunks (1 GB / 64 KiB) ist
das pro Anfrage ein Journal-Scan. Ein `HashMap<u64, ChunkEntry>` pro
`storage_key` löst das.

* **Datenschutz:** eine `ChunkEntry` enthält Pfade, Längen, Masken-Referenzen
  und Nonce – **kein** Klartext. Sie darf im Speicher bleiben.
* **Kosten:** Metadaten-Overhead (~100 B/Chunk ⇒ ~1,6 MB bei 16 k Chunks),
  Invalidierung beim erneuten Schreiben eines Chunks (`append_chunk_entry`,
  `storage.rs:1000`).
* **Urteil: nötig, sobald B1 auf echte Größen trifft** – sonst wird der
  Store-Weg durch den Journal-Scan unbrauchbar langsam. Kann in B1
  mitkommen, wenn man den Index aus `entry.chunks` des Transfers bedient
  (das existiert schon für Downloads, `engine.rs:3348` ff.).

#### B4 – Antwortfenster begrenzen

Zwischen `get_chunk` und dem Versiegeln der Antwort hält der Server bis zu
`MAX_BATCH_BYTES = 2 MiB` Klartext (ChunkBuffers + Frames). Ein
`MAX_SERVED_PLAINTEXT` (z. B. 256 KiB) verkleinert das Fenster und den
Dump-Inhalt drastisch.

* **Kosten:** mehr Runden, mehr Frames, mehr Latenz – und für Thema A
  kollidiert es mit dem Brief-Budget (A3) in die *richtige* Richtung: beide
  wollen kleinere Batches.
* **Urteil: ja**, als gemeinsame Konstante mit A3.

#### B5 – Speicher-Hygiene als Defense-in-depth

Was tatsächlich hilft, in dieser Reihenfolge:

1. **`madvise(MADV_DONTDUMP)`** auf den Heap-Regionen, die Klartext halten
   (Linux ≥ 3.4, auf Android vorhanden): die Region kommt nicht in den
   Core-Dump. Grober Schalter: `/proc/self/coredump_filter = 0x00`.
2. **`mlock`/`mlockall(MCL_CURRENT|MCL_FUTURE)`**: verhindert Auslagerung.
   Praktisch begrenzt durch `RLIMIT_MEMLOCK` (oft 64 KiB!) – ohne
   `prlimit`/CAP_IPC_LOCK unbrauchbar für große Puffer. Also: best effort,
   Fehler zählen und melden, nicht verschweigen.
3. **`MADV_WIPEONFORK`** (oder `MADV_DONTFORK`): kein Klartext im
   Kindprozess. `prctl(PR_SET_DUMPABLE, 0)` verhindert zusätzlich das
   `ptrace` durch Nicht-root.
4. **`explicit_bzero`/`zeroize`** vor `free` und vor `munlock` – das ist der
   Teil, der im Projekt schon sitzt (`SeedPayload::drop`).
5. **`memfd_secret`** (Linux ≥ 5.14) für wirklich heikle Puffer: der Speicher
   ist aus dem Kernel-Direktmap entfernt. Auf Android-Geräten nicht
   verlässlich vorhanden ⇒ Feature-Detection.

Rust-Kisten, die das bündeln: `secrecy` (nur Typ-Ebene, kein `mlock`),
`memsec`/`secure_types` (`memfd_secret`, `mprotect(PROT_NONE)` zwischen
Unlock-Scopes, best-effort `mlock`), `os-memlock` (dünne Wrapper). Alle
bringen eine neue Abhängigkeit ⇒ `core/Cargo.lock` muss von Hand gepflegt
werden und der Build läuft `--locked`.

* **Urteil: ja, aber als eigener PR nach B1**, mit klarem Text: „verkleinert
  das Fenster, verhindert root nicht“. Und mit einem Test, der die
  Syscalls nicht verspricht, sondern den Rückgabewert prüft (graceful
  degradation, `StoreStats`-artiger Zähler).

#### B6 – Der Publish-Aufruf selbst

`Engine::publish(name, data: Vec<u8>, …)` bekommt den ganzen Inhalt. FFI
(`bb_publish`, `ffi.rs:395`) und WASM (`publish`, `blackbox-wasm/src/lib.rs:160`)
kopieren ihn zusätzlich (`data.to_vec()`). Android liest vorher ein
`ByteArray`.

* **Option:** `publish_streaming(reader)` bzw. ein
  `bb_publish_begin/bb_publish_chunk/bb_publish_end`-Tripel. Dann hält der
  Prozess nur ein Chunk-Fenster.
* **Kosten:** neue ABI (drei Funktionen, Fehlerpfade, Tests auf beiden
  Seiten), Android muss die Datei streamen statt zu lesen.
* **Urteil: später, eigener Roadmap-Punkt.** Im README ehrlich benennen:
  „der Publish-Aufruf selbst hält den Inhalt einmal vollständig“.

#### B7 – Browser und Android

* **WASM:** kein `mlock`, kein `madvise`, kein Core-Dump – aber auch kein
  Swap im klassischen Sinn; der Browser kann den Speicher dennoch in einen
  Crash-Report schreiben. `BlindedStore::in_memory()` (`storage.rs:607`,
  gewählt in `engine.rs:1357`) heißt: im Browser liegt der Store **selbst**
  im Speicher – dann ist B1 dort wirkungslos, weil der „Store“ der Klartext-
  Nachbar ist (die Store-Dateien sind zwar blinded, liegen aber im
  WASM-Heap). Das muss im Text stehen, sonst verspricht B1 im Browser etwas,
  das es dort nicht gibt.
* **Android:** `MADV_DONTDUMP` wirkt; `mlock` ist durch die App-Sandbox und
  `RLIMIT_MEMLOCK` begrenzt; `android:debuggable`/`allowBackup` sind eigene,
  dokumentierte Themen.

### 3.4 Empfehlung für Thema B (gestaffelt)

1. **B2 zuerst, dann B1** – in einem PR, weil B1 ohne B2 den Publisher
   bricht: `publish` schreibt Deskriptor + Chunks in den Store, registriert
   `Seed`+`self.seeds`, und `ProviderContent` verliert das Feld `data`
   (Compilerfehler zeigen dann jede verbliebene Stelle – das ist der
   angenehmste Weg, die Redundanz wirklich zu entfernen).
2. **B3 + B4** im selben PR, sobald der Store-Weg der einzige ist: Index
   gegen den Journal-Scan, kleines Antwortfenster (gemeinsam mit A3).
3. **B5** als eigener PR (Härtung + Zähler + README-Satz).
4. **B6** als eigener Roadmap-Punkt.

### 3.5 Konkrete Eingriffspunkte

| Datei / Funktion | Änderung |
|---|---|
| `engine.rs:728–800` (`SeedPayload`) | Typ kann bleiben (für den Publish-Puffer), verliert aber seine Rolle als Dauer-Speicher; `Debug`-Schutz bleibt |
| `engine.rs:807` (`ProviderContent.data`) | Feld **entfernen**; `#[derive(Clone)]` verliert damit die teuerste Kopie |
| `engine.rs:1877–1990` (`Engine::publish`) | Chunks direkt in den Store (`put_chunk` + `append_chunk_entry`), `record_seed`, `self.seeds` füllen; `data` am Ende fallenlassen |
| `engine.rs:2447–2526` (`adopt_own_content`) | idempotent machen bzw. auf „descriptor + journal exists“ prüfen, damit B2 und der Resolve-Pfad sich nicht doppelt schreiben |
| `engine.rs:4012–4110` (`SeederHandler::handle`, `Chunk`-Zweig) | den `content.data`-Zweig streichen; immer über `seed_for`/`SeedHandler` |
| `engine.rs:4168–4272` (`SeedHandler`) | Batch-Budget `MAX_SERVED_PLAINTEXT`; `Zeroizing` je Chunk (heute schon); Wipe des Antwortpuffers nach dem Versiegeln prüfen |
| `engine.rs:3629` (`write_export`) | unverändert (dokumentierter Klartext), aber im Text neben B1 nennen |
| `storage.rs:810` (`get_chunk`) | ggf. Variante, die in einen vorhandenen Puffer schreibt (weniger Allokationen); `chunk_keystream`-Format **nicht** anfassen |
| `storage.rs:1104` (`load_descriptor`) | durch Index (B3) ergänzen: `chunk_entry(torrent_key, index)` |
| `engine.rs:3690` ff. (Demo-Katalog) | 96 KiB Inhalt nach demselben Muster in den Store, statt als `data` zu halten |
| `ffi.rs:395`, `blackbox-wasm/src/lib.rs:160` | nur, wenn B6 kommt |

### 3.6 Was README und ROADMAP danach sagen dürfen

**Heute (README, Limitierung 11, ~L1257):** „The blinded store does not
protect running memory. … while a node seeds a content, the cleartext of
that content is in its memory, and a process dump of a seeding node holds
it.“ Nach B1/B2 wird daraus:

> Ein seederender Knoten hält den Inhalt nicht mehr im Klartext. Er liest
> ihn Chunk für Chunk aus dem blinded store, prüft jeden Chunk gegen den
> Plan, versiegelt ihn in die Antwort und wischt ihn. Ein Prozess-Dump
> enthält höchstens das Fenster einer laufenden Antwort (≤ N KiB).

Und was **stehen bleiben muss**:

* root, `ptrace`, `/proc/<pid>/mem` und ein Dump, der *während* einer
  Antwort genommen wird, sehen das Fenster.
* Swap vor dem Locken, Allokator- und Serialisierungskopien.
* Der Publish-Aufruf hält den Inhalt einmal vollständig (bis B6).
* Der Export schreibt Klartext (bewusst, gestaged).
* Im Browser liegt der Store selbst im Speicher ⇒ dort gilt die Aussage nicht.

**Roadmap §1.5:** Der Absatz „**What it still needs.** … a seeded content
that is read from the blinded store chunk by chunk, and a transfer that
writes each chunk before the next arrives, would leave no whole content in
the process at all. That is a change of the shape of the store and of the
serving path, not a wipe“ ist exakt die Beschreibung von B1/B2 – dieser Satz
wird zur Umsetzung, nicht zur Absicht. Der Punkt darf erst dann „closed“
heißen, wenn **beides** steht: kein Dauer-Klartext **und** die
Härtung (B5) mit benannten Grenzen.

**README-Tabelle „What is next“ (~L1523)** hat die Zeile „the cleartext of a
seed does not stay in the memory“ – sie wandert nach dem Fix in die
erledigten Punkte, mit dem Preis (Platten-I/O, CPU pro Chunk) und dem
Beweis (Szenario + Regression).

**Checker:** `REQUIRED_FACTS["README.md"]` verlangt heute u. a. „the address
of a relay“, „sees the address of the client“, „the peer that answers“,
„not been audited“. Für B kommt kein neuer Pflichtfact hinzu, aber der Satz
zu Limitierung 11 wird geprüft gelesen werden – er darf nicht in
„geschützt“ umkippen.

### 3.7 Wie man es prüft

**Struktureller Beweis (der stärkste, den man ohne Forensik-Tooling hat):**

* Das Feld `ProviderContent.data` existiert nicht mehr ⇒ kein Pfad kann den
  ganzen Inhalt halten. Das ist eine Compiler-Garantie, kein Test.
* `engine::tests::a_published_content_is_served_from_the_store` – nach
  `publish` ist im Speicher kein `SeedPayload` mehr; der Handler liest den
  Store (nachweisbar über `StoreStats`, z. B. `stats.store.pool_blocks`
  wächst um 2×Chunks, und ein Chunk kommt mit korrektem Hash zurück).
* `engine::tests::the_payload_of_a_seed_is_wiped_when_the_last_copy_is_dropped`
  (existiert, `engine.rs`-Tests ab ~4397) wird angepasst: es gibt nur noch
  die Kopie des Aufrufers und das Antwortfenster.
* `engine::tests::a_seeded_payload_is_never_printed` bleibt (Debug-Schutz).

**Funktional:**

| Name (Vorschlag) | Prüft |
|---|---|
| `storage::tests::a_chunk_is_served_without_loading_the_whole_descriptor` | Index (B3) liefert dieselbe `ChunkEntry` wie der Journal-Scan |
| `node::tests::a_batch_of_a_seed_stays_within_the_served_window` | `MAX_SERVED_PLAINTEXT` greift, Antwort bleibt korrekt |
| `engine::tests::a_withdrawn_publication_leaves_no_plaintext_in_the_store` | `withdraw` räumt Store + `seeds` konsistent (heute: `served.remove`, `seeds.clear` in `engine.rs:2160`) |
| `engine::tests::publishing_twice_writes_the_same_chunks_again` | Idempotenz von B2 gegen `adopt_own_content` |
| `storage::tests::chunk_keystream_keeps_its_format_without_growing_past_the_target` | muss **unverändert** grün bleiben – Format-Garantie |

**Szenario (`sim.rs`):**

* `scenario_disk_forensics` (`sim.rs:495`) erweitern: nach dem Seeden wird
  der Store nach Klartext-Mustern durchsucht (existiert in Ansätzen) und
  zusätzlich geprüft, dass ein laufender Bedienvorgang nie mehr als
  `MAX_SERVED_PLAINTEXT` Klartext gleichzeitig hält (Zähler im Handler).
* Neues Szenario `scenario_seed_memory`: ein Seeder bedient N Chunks; die
  Metrik `seeded_plaintext_bytes` (neuer Zähler) ist nach jeder Antwort 0,
  und `store_bytes` > 0 – der Inhalt liegt also verschlüsselt, nicht im
  Klartext.
* **Ehrlich:** ein Szenario kann keinen Prozess-Dump untersuchen. Was es
  kann, ist die *Invariante* prüfen („der Prozess hält nie einen ganzen
  Inhalt“). Ein echter Forensik-Test (Dump erzeugen, nach Magic-Bytes
  suchen) wäre ein eigenes Werkzeug und ist heute nicht Teil der Suite.

**Nicht beweisbar:** dass keine Kopie im Allokator, im Serializer oder im
Kernel-Puffer bleibt. Das ist die Grenze, die im README stehen muss.

### 3.8 Restrisiko nach dem Fix

1. Das Antwortfenster (Batch-Budget) liegt im Klartext vor – klein, aber da.
2. Der Publish-Aufruf (bis B6) und der Export (immer).
3. Swap vor dem `mlock`, `RLIMIT_MEMLOCK`-Grenzen, fehlendes `mlock` im
   Browser.
4. root / Kernel / ein Dump während einer Antwort.
5. CPU-Kosten pro Chunk: ~1024 HMACs pro 64 KiB (Keystream) + 3 Datei-Reads
   + Hash. Das ist der Preis; er muss im Roadmap-Text stehen, sonst wirkt
   der Umbau wie eine Verschlechterung ohne Grund.

---

## 4. Reihenfolge, Abhängigkeiten, Aufwand

| Schritt | Inhalt | Hängt ab von | Größe |
|---|---|---|---|
| A-PR-1 | Engine auf die Box (`concealed_reply: true`, `allow_sender_disclosure: false`), fail-closed, Zähler, `CONCEALED_BATCH_BYTES`, Jitter in `sweep_box`, Tests + `scenario_concealed_reply`, README/ROADMAP-Drehung | – | 1 PR, mittel |
| A-PR-2 | Sammlung über die Box (A5), Schalter + Abwägung; Guard-Set (A4) erst mit 1.9 | A-PR-1 | 1 PR, mittel |
| B-PR-1 | `publish` schreibt in den Store, `record_seed`, `ProviderContent.data` entfernt, Seeder nur noch über den Store, Index (B3), `MAX_SERVED_PLAINTEXT` (B4), Szenario + Regressionen | – (parallel zu A möglich, teilt sich nur B4/A3) | 1 PR, groß |
| B-PR-2 | Speicher-Hygiene (B5): `MADV_DONTDUMP`, best-effort `mlock`, `MADV_WIPEONFORK`, `PR_SET_DUMPABLE`, Zähler, README-Satz | B-PR-1 | 1 PR, klein–mittel |
| B-PR-3 | Streaming-Publish (B6, ABI) | B-PR-1 | 1 PR, mittel |
| beide | README/ROADMAP/Web/Android-Texte + `scripts/check-anonymity-claims.py` um die neuen Pflichtaussagen erweitern | A-PR-1, B-PR-1 | Teil der PRs |

**Gemeinsame Konstante:** A3 (Brief-Budget) und B4 (Antwortfenster) sind
dieselbe Zahl aus zwei Richtungen. Sie sollte **einmal** definiert und von
beiden Seiten gelesen werden – sonst driften die Grenzen auseinander und ein
Transfer scheitert an einer Zahl, die niemand mehr zusammen sieht.

**Reihenfolge-Empfehlung:** A-PR-1 zuerst (es ist die Aussage, die das
Produkt heute falsch macht), dann B-PR-1/B-PR-2 (die Aussage, die das
Produkt heute offen zugibt), dann die Fortsetzungen. A-PR-1 ist auch der
kleinere, besser prüfbare Schritt.

---

## 5. Was ich geprüft habe – und was nicht

**Geprüft (Code gelesen, Zeilen oben belegt):** `node.rs` (Reply Box
vollständig: `build_reply_box`, `leave_letter`, `seal_letter`, `keep_letter`,
`collect_from_box`, `sweep_box`, `open_letter`, `resolve_box_relays`;
Guards in `request_version`; `request_concealed`/`request_revealing`;
`serve_chunk_batch`), `engine.rs` (`NodeConfig`-Literal, `publish`,
`adopt_own_content`, `resolve_descriptor_inner`, `pump_transfers`,
`SeederHandler`, `SeedHandler`, `SeedPayload`, Demo-Katalog, `write_export`),
`storage.rs` (`get_chunk`, `put_chunk`, `append_chunk_entry`,
`load_descriptor`, `load_chunk_entries`, `chunk_keystream`), `discovery.rs`
(`OverlayShard::query`), `sim.rs` (Szenarien-Liste, `qa_config`),
`tests/anonymity.rs` (Aufbau, `concealed_reply: false`), README
(Limitierungen 11/21, „What is next“), ROADMAP (§1.5, §1.8, §1.9, §1.10),
`scripts/check-anonymity-claims.py` (Pflichttexte, Pflichtfacts, Grenzen).

**Nicht geprüft / offen:**

* Keine Laufzeitmessung. Die CPU-/I/O-Aussagen zu B1 sind aus der Struktur
  abgeleitet (3 Reads, 1 HMAC pro 64 Byte, Format-Test gepinnt), nicht
  gemessen. **Vor** dem B-PR gehört ein Benchmark, sonst ist die
  Aufwandsangabe im Roadmap-Text geraten.
* Kein lokales Rust-Toolchain in dieser Umgebung: kompiliert wird nur in CI
  (~7–9 min pro Zyklus). Jede Code-Änderung muss dort verifiziert werden.
* Ob `adopt_own_content` nach B2 doppelt schreibt, ist aus dem Code
  plausibel, aber nicht im Test nachgestellt.
* Ob der WASM-Store tatsächlich den gesamten Klartext im Heap hält
  (`BlindedStore::in_memory`), habe ich aus dem Konstruktor abgeleitet
  (`storage.rs:607`, `engine.rs:1357`), nicht im Browser nachgemessen.
* Die Zahlen zu PIR und SURB stammen aus der Sekundärliteratur (siehe
  Quellen) und dienen hier nur der Abgrenzung, nicht als Bauplan.

### Quellen (extern, für die Abgrenzung in §2.4 und §3.3)

* PIR-Kosten und Grenzen: Henzinger et al., *SimplePIR/DoublePIR* (USENIX
  Security '23); Zhou et al., eprint 2022/609; *Hintless PIR* (2024);
  Beimel–Ishai–Malkin zu Ω(n) ohne Preprocessing; Corrigan-Gibbs–Kogan zu
  C·T ≥ Ω(n) bei Hint-Schemata.
* Reply Blocks / SURB: Nym-Spezifikation (Sphinx-basiert; ein SURB pro
  Antwortfragment, MultiSURBs, Gültigkeit an Key-Rotation gebunden, „SURB
  hoarding“ als zielgerichteter Angriff); Tor-Onion-Service-Rendezvous als
  Referenz für „keiner lernt die IP des anderen“.
* Speicher-Hygiene: `madvise(2)` `MADV_DONTDUMP`/`MADV_WIPEONFORK`,
  `mlock(2)`/`RLIMIT_MEMLOCK`, `prctl(2)` `PR_SET_DUMPABLE`,
  `/proc/<pid>/coredump_filter`, `memfd_secret(2)`; Rust-Kisten `secrecy`,
  `memsec`/`secure_types`, `os-memlock`.
