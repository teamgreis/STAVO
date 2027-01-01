<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
stavoStartSession();
if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

$authKeys = ['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user', 'stavo_sp_user'];
$signedIn = false;
foreach ($authKeys as $key) {
    if (is_string($_SESSION[$key] ?? null) && trim($_SESSION[$key]) !== '') {
        $signedIn = true;
        break;
    }
}
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#7254c6">
  <title>STAVO-Handbuch</title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="site-header">
  <div class="container header-inner">
    <a class="brand-link" href="index.php"><span class="brand-mark" aria-hidden="true">S</span><span>STAVO-Handbuch<span class="brand-sub">Wegweiser für alle Nutzergruppen</span></span></a>
    <nav aria-label="Handbuchnavigation">
      <ul class="nav-list">
        <li><a href="index.php">Startseite</a></li>
        <?php if ($signedIn): ?><li><a href="onboarding.php">Einführung</a></li><?php endif; ?>
        <li><a href="#sicherheit">Sicherheit</a></li>
      </ul>
    </nav>
  </div>
</header>
<main class="container handbook-wrap">
  <header class="handbook-heading">
    <p class="tag">STAVO · Handbuch</p>
    <h1>So findest du dich in STAVO zurecht</h1>
    <p>Dieses Handbuch erklärt die üblichen Bereiche und Abläufe. Die konkrete Oberfläche deiner Schule kann abweichen: Administration kann Module ausschalten, und deine Gruppe sowie persönlichen Berechtigungen bestimmen, was du sehen und bearbeiten darfst.</p>
    <?php if ($signedIn): ?><p><a class="btn guide-primary" href="onboarding.php">Einführung ansehen</a></p><?php endif; ?>
  </header>

  <nav class="handbook-index surface" aria-label="Inhaltsverzeichnis">
    <h2>Inhalt</h2>
    <ol>
      <li><a href="#start">Startseite und Navigation</a></li>
      <li><a href="#gruppen">Konten, Gruppen und Berechtigungen</a></li>
      <li><a href="#portale">Die Portale</a></li>
      <li><a href="#alltag">Typische Abläufe</a></li>
      <li><a href="#kontosicherheit">Konto und Datenschutz</a></li>
      <li><a href="#mobil">Handy, Tablet und PWA</a></li>
      <li><a href="#probleme">Wenn etwas nicht funktioniert</a></li>
      <li><a href="#sicherheit">Notfallhinweise und Grenzen</a></li>
      <li><a href="#administration">Hinweise für Administration</a></li>
    </ol>
  </nav>

  <section id="start" class="surface handbook-section">
    <h2>1. Startseite und Navigation</h2>
    <p>Die Startseite bündelt – abhängig von der Schulkonfiguration – Ankündigungen, Termine, Kalender und öffentliche Informationskarten. Die obere Navigation verbindet die verfügbaren Bereiche. Auf schmalen Bildschirmen kann sie seitlich verschoben werden.</p>
    <ul>
      <li>Öffne nur die Bereiche, die für deine Aufgabe vorgesehen sind.</li>
      <li>Ein fehlender Link oder eine Zugriffsmeldung kann an einer deaktivierten Funktion oder fehlenden Berechtigung liegen.</li>
      <li>Das Handbuch ist ohne Anmeldung lesbar; die verpflichtende Einführung startet nach der Anmeldung für jedes Konto.</li>
    </ul>
  </section>

  <section id="gruppen" class="surface handbook-section">
    <h2>2. Konten, Gruppen und Berechtigungen</h2>
    <p>Ein Konto ist einer Rolle und möglicherweise mehreren schulischen Gruppen zugeordnet. Gruppen können zum Beispiel Klassen- oder Arbeitsgruppen oder eigene Personalrollen sein. Berechtigungen werden durch die Administration vergeben; Gruppenmitgliedschaft allein ist keine Erlaubnis, Daten beliebiger anderer Personen einzusehen.</p>
    <ul>
      <li>Schüler:innen und Eltern nutzen den Schüler- &amp; Elternbereich; Elternzugriffe hängen von der eingerichteten Zuordnung und Freigabe ab.</li>
      <li>Lehrkräfte und berechtigte Teammitglieder nutzen je nach Aufgabe das Lehrer-Portal, Kommunikation &amp; Hilfe oder freigegebene Verwaltungsbereiche.</li>
      <li>Die Administration verwaltet Konten, Gruppen, Module und Inhalte. Rechte sollten nach dem Prinzip der notwendigen Mindestberechtigung vergeben werden.</li>
      <li>Wenn du eine benötigte Funktion nicht siehst, bitte die schulische STAVO-Administration um Prüfung. Verwende nicht das Konto einer anderen Person.</li>
    </ul>
  </section>

  <section id="portale" class="surface handbook-section">
    <h2>3. Die Portale</h2>
    <div class="handbook-grid">
      <article><h3>Startseite</h3><p>Schulweite Ankündigungen, Termine und veröffentlichte Inhalte. Die Darstellung wird von der Schule eingerichtet.</p><a href="index.php">Startseite öffnen</a></article>
      <article><h3>Stunden- und Vertretungsplan</h3><p>Der Planbereich zeigt veröffentlichte Wochenpläne und datumsbezogene Vertretungen, sofern die Schule diese pflegt.</p><a href="plan.php">Planbereich öffnen</a></article>
      <article><h3>Schüler:innen &amp; Eltern</h3><p>Je nach Freigabe: Profil, Klassenbuchinformationen, Hausaufgaben, Anwesenheit, Entschuldigungen und verknüpfte Schülerprofile.</p><a href="student_parent.php">Bereich öffnen</a></article>
      <article><h3>Lehrer-Portal</h3><p>Berechtigte Lehrkräfte können unter anderem Hausaufgaben, Klassenbuch, Anwesenheit, Entschuldigungen und Leistungsnachweise für zugewiesene Klassen verwalten.</p><a href="teachers.php">Bereich öffnen</a></article>
      <article><h3>Kommunikation &amp; Hilfe</h3><p>Je nach Berechtigung: interne Nachrichten, sichere Dateien, vertrauliche Gesprächsanfragen, Aufgaben, Räume und Gruppenarbeitsbereiche.</p><a href="stavo_hub.php">Bereich öffnen</a></article>
      <article><h3>Team-Studio</h3><p>Verwaltung für berechtigte Personen: Inhalte, Kalender, Konten, Klassen, Design, Module, Systemeinstellungen und weitere Schulfunktionen.</p><a href="admin.php">Anmelden / öffnen</a></article>
      <article><h3>Monitor-Board</h3><p>Für öffentliche Folien ist kein Login nötig. Interne bzw. Lehrkräfte-Folien sind zugriffsbeschränkt; Monitore im Lehrerzimmer benötigen den von der Schule eingerichteten Zugang.</p><a href="display.php">Monitor-Board öffnen</a></article>
      <article><h3>Profile und Dokumente</h3><p>Das Profil zeigt die für dein Konto freigegebenen Kontaktdaten und Dokumente. Ausweise und Bescheinigungen sind nur für berechtigte Personen zugänglich.</p><a href="profile.php">Profil öffnen</a></article>
    </div>
  </section>

  <section id="alltag" class="surface handbook-section">
    <h2>4. Typische Abläufe</h2>
    <h3>Anmelden und abmelden</h3>
    <ol>
      <li>Öffne das Portal, das deine Schule für deine Rolle vorgesehen hat.</li>
      <li>Gib deine eigenen Zugangsdaten ein. Staff-Konten richten zusätzlich die verpflichtende Mehr-Faktor-Anmeldung ein.</li>
      <li>Nach der ersten Anmeldung durchläufst du die STAVO-Einführung. Die Berechtigung wird für dein Konto gespeichert.</li>
      <li>Wähle zum Beenden „Logout“; auf gemeinsam genutzten Geräten schließe danach auch das Browserfenster.</li>
    </ol>
    <h3>Hausaufgaben und Abgaben</h3>
    <p>Lehrkräfte erstellen und verwalten Aufgaben im Lehrer-Portal. Schüler:innen können sie im Schüler- &amp; Elternbereich ansehen und – falls von der Schule freigeschaltet – Abgaben einreichen. Eltern sehen nur Informationen zu verbundenen Profilen, soweit diese freigegeben sind. Achte beim Foto-Upload darauf, keine unnötigen Personen oder privaten Inhalte mit aufzunehmen.</p>
    <h3>Anwesenheit und Entschuldigungen</h3>
    <p>Berechtigte Lehrkräfte erfassen Anwesenheiten im dafür vorgesehenen Portal. Online-Entschuldigungen sind ein Übermittlungsweg, keine automatische schulische Genehmigung. Halte dich an die Abläufe und Fristen deiner Schule und wende dich bei dringenden Korrekturen direkt an das Sekretariat bzw. die zuständige Lehrkraft.</p>
    <h3>Klassen, Gruppen und interne Teamarbeit</h3>
    <p>Schuladministration richtet Klassen, Konten, Elternverknüpfungen, Gruppen und Rechte ein. Interne Aufgaben, Nachrichten und Raumreservierungen sind nur für freigeschaltete Konten vorgesehen. Prüfe Empfänger:innen vor dem Versenden vertraulicher Informationen.</p>
    <h3>Stundenplan und Vertretungen</h3>
    <p>Der öffentliche Plan zeigt die Klassenpläne und Vertretungen. Im Schüler- und Elternbereich steht für freigegebene Profile der persönliche Wochenplan mit individuellen Abweichungen; tagesaktuelle Vertretungen sind dort nicht eingerechnet. Berechtigte verwalten die Abweichungen in der Stundenplanverwaltung. Prüfe bei kurzfristigen Änderungen zusätzlich die offiziellen schulischen Kommunikationswege.</p>
  </section>

  <section id="kontosicherheit" class="surface handbook-section">
    <h2>5. Konto und Datenschutz</h2>
    <ul>
      <li>Verwende ein einzigartiges, langes Passwort. MFA ist freiwillig; wenn du sie aktivierst, bewahre die Wiederherstellungscodes geheim auf und verwende jeden Code nur einmal.</li>
      <li>Ändere dein Passwort über die Profilfunktion, wenn sie für dein Konto verfügbar ist. Wenn du es vergessen hast, wende dich an die schulische Administration.</li>
      <li>Teile keine Anmeldedaten, MFA-Codes oder Wiederherstellungscodes. Administration darf dich nicht auffordern, einen Einmalcode weiterzugeben.</li>
      <li>Öffne und ändere nur die Informationen, die du für deine Aufgabe benötigst. Exportiere oder fotografiere Schuldaten nicht ohne schulische Freigabe.</li>
      <li>Bei einem vermuteten Konto- oder Datenschutzvorfall sofort den festgelegten schulischen Meldeweg verwenden.</li>
    </ul>
    <p>STAVO ersetzt weder die Datenschutzinformationen deiner Schule noch deren verbindliche Anweisungen. Eine aktivierte Funktion ist nicht automatisch für jeden Einsatzzweck oder jedes Land rechtlich freigegeben.</p>
  </section>

  <section id="mobil" class="surface handbook-section">
    <h2>6. Handy, Tablet und PWA</h2>
    <p>STAVO passt sein Layout an Handy, Tablet und Desktop an. Auf unterstützten Browsern kannst du die Website über die Browserfunktion zum Installieren oder „Zum Home-Bildschirm“ wie eine App ablegen.</p>
    <ul>
      <li>Für Installation und Anmeldung muss STAVO über HTTPS erreichbar sein.</li>
      <li>Die Offline-Seite ist ein Hinweis-/Wiederaufruf-Fallback. STAVO-Funktionen, die eine Datenbankverbindung brauchen, arbeiten offline nicht.</li>
      <li>Installiere STAVO auf gemeinsam verwendeten oder verwalteten Geräten nur nach den Regeln deiner Schule.</li>
      <li>Bei Darstellungs- oder Drehproblemen zuerst aktualisieren. Bleibt der Fehler bestehen, Gerät, Browser, Seite und Uhrzeit an die Administration melden – keine Schuldaten mitschicken.</li>
    </ul>
  </section>

  <section id="probleme" class="surface handbook-section">
    <h2>7. Wenn etwas nicht funktioniert</h2>
    <dl class="handbook-faq">
      <dt>Ich sehe plötzlich die Datenbankeinrichtung.</dt>
      <dd>Gib dort nicht erneut Zugangsdaten ein, wenn STAVO bereits eingerichtet ist. Lade die Seite einmal neu. Wenn der Hinweis bleibt, melde der Administration Uhrzeit, aufgerufene Seite und angezeigte Fehlermeldung.</dd>
      <dt>Mein Zugang funktioniert, aber ein Bereich fehlt.</dt>
      <dd>Prüfe, ob du das passende Konto verwendest. Bitte die Administration, Modulstatus und individuelle Gruppen-/Rechtezuweisung zu prüfen.</dd>
      <dt>Ich kann mich nicht anmelden oder habe MFA verloren.</dt>
      <dd>Wiederhole Passwörter oder Einmalcodes nicht endlos. Nutze einen noch vorhandenen Wiederherstellungscode. Wenn du noch angemeldet bist, kannst du MFA im Profil nach Passwortbestätigung zurücksetzen. Andernfalls kann ein aktiver Admin MFA für dein Konto nach eigener Passwortbestätigung zurücksetzen. Ist kein anderer Admin verfügbar, wende dich an den Betreiber über den festgelegten Identitätsprüfungsweg.</dd>
      <dt>Meine Änderung oder Abgabe scheint nicht gespeichert.</dt>
      <dd>Prüfe die Bestätigung in STAVO und lade nicht mehrfach ab, wenn du unsicher bist. Notiere Zeitpunkt und betroffene Funktion und frage die zuständige Person, ob der Eintrag angekommen ist.</dd>
      <dt>Die Seite ist langsam oder nicht erreichbar.</dt>
      <dd>Prüfe Netzwerk und Browser und versuche es nach kurzer Zeit erneut. Bei einem andauernden Fehler die Administration kontaktieren. Ein grüner Healthcheck allein bedeutet nicht, dass alle Funktionen oder externen Systeme verfügbar sind.</dd>
    </dl>
  </section>

  <section id="sicherheit" class="surface handbook-section">
    <h2>8. Notfallhinweise und Grenzen</h2>
    <p>Die Systemabschaltung in STAVO sperrt den Zugriff innerhalb der Anwendung. Monitorhinweise sind keine Sirene, kein Notruf und keine externe Alarmierung. Bei Gefahr gelten die offiziellen Notfallpläne deiner Schule und die örtlichen Notrufwege. Die Anwendung darf diese nicht ersetzen.</p>
    <p>Notfallpläne und regionale Abläufe müssen durch die Schule geprüft und aktuell gehalten werden. Verlasse dich nicht auf einen unverifizierten Bildschirmhinweis, wenn die Situation vor Ort anderes erfordert.</p>
  </section>

  <section id="administration" class="surface handbook-section">
    <h2>9. Hinweise für Administration</h2>
    <h3 id="setup-checklist">Einrichtungs-Tutorial: von der Installation bis zum Schulbetrieb</h3>
    <ol>
      <li><strong>Server sicher starten.</strong> Für Docker Compose im Repository <code>sh scripts/start-stavo.sh</code> ausführen. Beim ersten Start werden Datenbank, Datenbanknutzer und zufällige Zugangsschlüssel angelegt. Die geschützte <code>.env</code>-Datei sichern und niemals veröffentlichen. Apache sperrt sensible Dateien über <code>.htaccess</code>; Nginx/YunoHost ignoriert diese Dateien und muss die Regeln aus <code>docs/nginx-sensitive-paths.conf</code> serverseitig einbinden. Bei manueller Bereitstellung Datenbank und dedizierten Nutzer vorbereiten; STAVO erzeugt den MFA-Schlüssel bei der ersten MFA-Einrichtung automatisch und speichert ihn geschützt unter <code>data/app-key.php</code>.</li>
      <li><strong>Ersteinrichtung abschließen.</strong> Land, Region und IANA-Zeitzone sorgfältig auswählen und das erste Admin-Konto anlegen. Das Admin-Passwort darf nicht mit einem Datenbank- oder Serverpasswort identisch sein.</li>
      <li><strong>Optional MFA aktivieren.</strong> Wenn du MFA verwenden möchtest, richte sie im Profil ein und bewahre die Wiederherstellungscodes getrennt und geschützt auf. STAVO lässt sich auch ohne MFA starten. Danach am roten Startknopf STAVO starten. Ohne aktiven Admin-Zugang kann die Anwendung nicht wieder eingeschaltet werden.</li>
      <li><strong>Schulprofil und Betriebshinweise pflegen.</strong> Im Team-Studio unter „Design &amp; Texte“ Schulname, Kontaktstellen, Logos und standortbezogene Hinweise ergänzen. Datenschutz, Impressum und Einsatzfreigaben müssen von der Schule geprüft werden.</li>
      <li><strong>Konten, Rollen und Gruppen einrichten.</strong> Im Bereich „Konten“ nur benötigte Konten anlegen. Unter „Gruppen &amp; Zugriffsrechte“ Gruppen und eigene Personalrollen erstellen; Rechte nach dem Mindestbedarf vergeben und Eltern nur mit geprüften Schülerprofilen verknüpfen.</li>
      <li><strong>Module und Inhalte freigeben.</strong> Unter „Backup &amp; System“ nur freigegebene Module aktivieren. Danach Klassen, Lehrkräfte, Stundenpläne, Kalender, Ankündigungen, Monitorfolien und weitere Inhalte schrittweise einrichten. Prüfe Sichtbarkeit und Berechtigungen, bevor Inhalte veröffentlicht werden.</li>
      <li><strong>Sicherheit und Wiederherstellung testen.</strong> Mit Testkonten die erwarteten Rollen und Zugriffsgrenzen prüfen. Ein vollständiges Datenbank-Backup und einen Wiederherstellungstest außerhalb der App planen; der verschlüsselte STAVO-Teildatenexport ersetzt kein Datenbank-Backup.</li>
      <li><strong>Einführung für alle Konten beachten.</strong> Nach der Anmeldung muss jedes Konto die rollenbezogene STAVO-Einführung abschließen. Erst danach sind die normalen Bereiche freigeschaltet. Das Handbuch bleibt jederzeit zum Nachschlagen verfügbar.</li>
    </ol>
    <p>Die Systemsteuerung kann STAVO vollständig not-abschalten. Danach bleibt für einen aktiven Admin nur die Anmeldung und der Startknopf erreichbar. Bereits veröffentlichte statische Dateien und Offline-Cache-Inhalte lassen sich damit nicht rückwirkend sperren; sensible Daten daher nie in öffentliche Dateien oder Offline-Inhalte legen.</p>
    <ul>
      <li>Richte Schulname, Kontakt- und Rechtsinformationen, Zeitzone, Module, Gruppen und Rollen passend zur konkreten Schule ein.</li>
      <li>Vergib Berechtigungen nach Aufgaben und Mindestbedarf; deaktiviere nicht mehr benötigte Konten zeitnah.</li>
      <li>Wenn MFA aktiviert wird, nutzt STAVO den automatisch gespeicherten `STAVO_APP_KEY` aus `data/app-key.php` oder ein identisch gesetztes Server-Secret. Sichere die Schlüsseldatei zusammen mit der Serverkonfiguration; ersetze sie bei bestehenden MFA-Konten nicht durch einen neuen Schlüssel. Ein Passwort-Reset beendet bestehende Kontositzungen.</li>
      <li>Der System-Healthcheck zeigt Datenbank- und Basisschema-Verfügbarkeit, nicht die Vollständigkeit des Backups oder die Verfügbarkeit jeder Funktion.</li>
      <li>Ein Admin-Datenexport ist kein vollständiges Datenbank-Backup. Plane getrennte verschlüsselte Backups, Restore-Tests, Monitoring und einen geregelten Update-/Wiederherstellungsweg.</li>
      <li>Vor produktiver Nutzung mit echten Schuldaten müssen Datenschutz, Rechtsgrundlage, Auftragsverarbeitung, Sicherheitsprüfung, Betrieb und schulische Freigabe für das konkrete Deployment geprüft werden.</li>
    </ul>
    <p>Weitere Betreiberhinweise und offene Freigabe-Nachweise stehen in der Repository-Datei <code>docs/official-school-use-readiness.md</code>. Der Ordner <code>docs</code> ist absichtlich nicht direkt über den Webserver abrufbar.</p>
  </section>

  <p class="handbook-end"><a href="index.php">Zur STAVO-Startseite</a></p>
</main>
</body>
</html>
