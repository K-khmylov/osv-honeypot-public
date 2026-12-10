# OSV Honeypot – monitorovanie útokov a ochrana servera

Semestrálna práca z predmetu **Operačné systémy a virtualizácia (OSV)**, (3I0J301)  
Autor: Bc. Kanstantsin Khmylou

## 1. Základné informácie o projekte

Projekt nasadzuje na verejnom VPS v Microsoft Azure sadu služieb v Docker kontajneroch, ktoré:

- **zachytávajú reálne útoky z internetu** – falošný SSH server (Cowrie) a falošná webová prihlasovacia stránka (WordPress/phpMyAdmin),
- **zachytávajú malvér** – súbory, ktoré útočník do pasce stiahne alebo vytvorí, sa uložia do karantény (nikdy sa nespúšťajú) a administrátor dostane ich SHA-256 s odkazom na VirusTotal,
- **ukladajú a vizualizujú útoky** – logy sa ukladajú do Loki a zobrazujú v Grafane (mapa útokov podľa krajín, najčastejšie heslá, mená a príkazy),
- **chránia skutočný server** – CrowdSec automaticky blokuje IP adresy útočníkov na skutočných službách servera,
- **upozorňujú administrátora** – vlastný Telegram bot posiela upozornenia v reálnom čase a štatistiky na požiadanie,
- **zálohujú dáta** – každú noc sa automaticky vytvára záloha všetkých dôležitých dát.

Honeypot (pasca) je zámerne zraniteľne vyzerajúci systém. Útočník sa „prihlási“, no ocitne sa v emulovanom prostredí. Jeho príkazy sa nevykonávajú, iba zaznamenávajú.

### Architektúra

Systém má štyri vrstvy: **pasce** prijímajú útoky, zapisujú ich do **logov**, interné služby ich **spracujú** a výsledok sa dostane k administrátorovi ako **dashboard, upozornenie alebo blokovanie**.

```mermaid
flowchart LR
    I(["🌐 Internet<br/>boty a útočníci"])
 
    subgraph P["① Pasce · sieť traps"]
        C["🪤 Cowrie<br/>falošný SSH · port 22"]
        W["🪤 Webtrap<br/>falošný web · port 80"]
    end
 
    L[("② JSON logy<br/>zdieľaný volume")]
    Q[("☣️ Karanténa<br/>zachytené súbory,<br/>nikdy sa nespúšťajú")]
 
    subgraph S["③ Spracovanie · sieť internal"]
        A["Alloy<br/>+ krajina podľa IP"]
        LK[("Loki<br/>úložisko, 30 dní")]
        CS["CrowdSec<br/>vyhodnotenie útoku"]
        B["Telegram bot"]
    end
 
    subgraph O["④ Výstupy"]
        G["📊 Grafana<br/>mapa a štatistiky"]
        F["🛡️ Firewall<br/>blokovanie IP"]
        T["📱 Telegram<br/>upozornenia, /stats"]
        VT["🔍 VirusTotal<br/>analýza podľa SHA-256"]
    end
 
    I --> C
    I --> W
    C --> L
    W --> L
    C -->|stiahnutý malvér| Q
    L --> A --> LK --> G
    L --> CS --> F
    L --> B --> T
    T -.->|odkaz| VT
 
    classDef trap fill:#fde2e2,stroke:#d64545,color:#000
    classDef quar fill:#efe2f7,stroke:#8a3fb0,color:#000
    classDef proc fill:#e3edfb,stroke:#3b6fb6,color:#000
    classDef out fill:#e6f4e6,stroke:#3a8a3a,color:#000
    class C,W trap
    class Q quar
    class A,LK,CS,B proc
    class G,F,T,VT out
```

Pasce (červené) sú jediné služby dostupné z internetu a sú v samostatnej Docker sieti. Interné služby (modré) iba čítajú logy pascí – pasca sa k nim nedostane. Súbory, ktoré útočník do pasce stiahne, končia v karanténe (fialová) – nikdy sa nespúšťajú a nezálohujú, bot o nich pošle iba hash a odkaz na VirusTotal.

**Prístup na server** – útočník a administrátor používajú iné cesty:

```mermaid
flowchart LR
    AT(["🤖 Útočník"])
    AD(["👤 Administrátor"])

    subgraph VM["Azure VM"]
        TRAP["🪤 Pasce<br/>porty 22 a 80"]
        FW{{"🛡️ Firewall<br/>čierna listina CrowdSec"}}
        SSH["🔑 Skutočný SSH<br/>port 22222, iba kľúč"]
        GR["📊 Grafana<br/>iba vnútri servera"]
    end

    AT -->|útoky stále zaznamenávané| TRAP
    AT -->|po zablokovaní: zamietnutý| FW
    AD -->|SSH kľúč| FW
    FW --> SSH
    SSH -.->|SSH tunel| GR

    classDef trap fill:#fde2e2,stroke:#d64545,color:#000
    classDef safe fill:#e6f4e6,stroke:#3a8a3a,color:#000
    class TRAP trap
    class FW,SSH,GR safe
```

Firewall blokuje útočníkov iba pred skutočnými službami servera (reťazec iptables `INPUT`). Prevádzka do pascí ide cez reťazec `FORWARD`, preto pasca útočníka zaznamenáva aj po zablokovaní.

### Priebeh útoku

Typický útok bota v piatich fázach – od hádania hesla cez pokus o inštaláciu malvéru až po upozornenie administrátora:

```mermaid
sequenceDiagram
    autonumber
    actor B as 🤖 Bot útočníka
    participant C as 🪤 Cowrie
    participant CS as 🛡️ CrowdSec
    participant G as 📊 Loki + Grafana
    participant T as 📱 Telegram bot
    actor A as 👤 Administrátor
    participant V as 🔍 VirusTotal

    rect rgba(214, 69, 69, 0.12)
    Note over B,CS: 1. Hádanie hesla
    B->>C: root / 123456
    C-->>B: zlé heslo
    C->>CS: pokus o prihlásenie (log)
    CS->>CS: zablokuje IP pre skutočný SSH na 4 h
    end

    rect rgba(230, 160, 40, 0.15)
    Note over B,C: 2. „Úspešné“ prihlásenie do pasce
    B->>C: root / root123
    C-->>B: vitajte (emulovaný Linux)
    B->>C: uname -a, test, či nejde o honeypot
    C-->>B: falošné odpovede – nič sa reálne nevykoná
    end

    rect rgba(138, 63, 176, 0.12)
    Note over B,C: 3. Pokus o inštaláciu malvéru
    B->>C: wget http://…/miner.sh, kľúč do authorized_keys
    C->>C: uloží súbor do karantény (SHA-256), nespustí ho
    B->>C: SSH tunel / proxy cez server
    C-->>B: zamietnuté (forwarding je vypnutý)
    end

    rect rgba(59, 111, 182, 0.12)
    Note over C,G: 4. Záznam a vizualizácia
    C->>G: udalosti + krajina podľa IP
    G-->>A: mapa útokov, top heslá a príkazy
    end

    rect rgba(58, 138, 58, 0.12)
    Note over C,V: 5. Upozornenie a analýza
    C->>T: zachytený súbor
    T->>A: ☣️ súbor v pasci – SHA-256 + odkaz na VirusTotal
    B->>C: odhlásenie
    C->>T: relácia ukončená
    T->>A: 🔓 Prihlásenie do pasce – IP, krajina, heslo, príkazy
    A->>V: otvorí odkaz (vyhľadanie podľa hashu)
    V-->>A: napr. 32/60 antivírusov: trojan (malkey)
    end
```

| Služba | Kde a ako beží | Úloha |
|---|---|---|
| `cowrie` | Docker kontajner, hotový image `cowrie/cowrie` | SSH honeypot na porte 22, zapisuje každý pokus o prihlásenie a každý príkaz, stiahnuté súbory ukladá do karantény |
| `webtrap` | Docker kontajner, vlastný image (Python, priečinok `webtrap/`) | webová pasca na porte 80, falošný WordPress a phpMyAdmin |
| `alloy` | Docker kontajner, image `grafana/alloy` | číta logy oboch pascí, doplní krajinu podľa IP (GeoIP), posiela do Loki |
| `loki` | Docker kontajner, image `grafana/loki` | úložisko logov, uchováva 30 dní |
| `grafana` | Docker kontajner, image `grafana/grafana-oss` | dashboard s mapou útokov a štatistikami |
| `geoipupdate` | Docker kontajner, image `maxmind/geoipupdate` | sťahuje a aktualizuje databázu GeoLite |
| `crowdsec` | Docker kontajner, image `crowdsecurity/crowdsec` | vyhodnocuje logy Cowrie a rozhoduje o blokovaní IP |
| `bot` | Docker kontajner, vlastný image (Python, priečinok `bot/`) | Telegram bot – číta logy oboch pascí priamo (nie cez Loki); upozornenia (aj na malvér s odkazom na VirusTotal), `/stats`, denný prehľad |
| firewall bouncer | priamo na hostiteľovi, balík `crowdsec-firewall-bouncer-iptables` (systemd služba) | prenáša rozhodnutia CrowdSec do iptables |
| zálohovanie | priamo na hostiteľovi, skript `scripts/backup.sh` a systemd timer | denná záloha dát o 03:00 |

**Image** je šablóna kontajnera (programy a knižnice), z ktorej Docker kontajner spúšťa. Hotové image sa sťahujú z Docker Hub, vlastné sa zostavujú z `Dockerfile` v repozitári.

**Izolácia sietí:** pasce sú v sieti `traps`, interné služby v sieti `internal`. Pasce sa k Loki, Grafane ani CrowdSec nedostanú. Dáta si služby vymieňajú cez zdieľané volumes (pasce zapisujú, ostatní iba čítajú – `:ro`).

**Útočník stratí prístup k serveru, ale pasca ho ďalej zaznamenáva:** bouncer blokuje IP adresy v reťazci iptables `INPUT`, cez ktorý ide prevádzka k službám na hostiteľovi (skutočný SSH). Prevádzka do Docker kontajnerov s publikovanými portami (pasce) ide cez reťazec `FORWARD`, preto pasca vidí útočníka aj po zablokovaní.

## 2. Čo treba pripraviť vopred

Návod je napísaný pre Microsoft Azure a Windows na strane klienta. Pri inom poskytovateľovi VPS stačí v jeho firewalle otvoriť porty 22, 80 a 22222 (TCP). Od kroku 3.2 je postup rovnaký. Na Linuxe/macOS sú príkazy `ssh` rovnaké, kľúč je v `~/.ssh/`.

Všetky hodnoty, ktoré získate a sú označené **➜ zapísať**, si uložte napr. do notepadu (použijú sa v kroku 3.6).

### 2.1 Predplatné Azure

Pre študentov: https://azure.microsoft.com/free/students → **Start free** → prihlásenie univerzitným e-mailom (napr. `meno@stud.uniza.sk`). Platobná karta nie je potrebná, predplatné obsahuje kredit na 12 mesiacov a bezplatnú VM veľkosti B2ats_v2.

**Kontrola:** portal.azure.com → do vyhľadávania *Subscriptions* → je tam aktívne predplatné (napr. *Azure for Students*).

### 2.2 SSH kľúč na vlastnom počítači

V PowerShelli:

```powershell
New-Item -ItemType Directory -Force $env:USERPROFILE\.ssh
ssh-keygen -t ed25519 -C "osv-honeypot" -f $env:USERPROFILE\.ssh\osv_honeypot
Get-Content $env:USERPROFILE\.ssh\osv_honeypot.pub
```

- prvý príkaz vytvorí priečinok `.ssh`, ak ešte neexistuje.
- `ssh-keygen` sa spýta na heslo ku kľúču (passphrase). Pri písaní sa nič nezobrazuje, je to normálne. Heslo si zapamätajte, zadáva sa pri každom pripojení.
- posledný príkaz vypíše **verejný kľúč** – riadok začínajúci `ssh-ed25519 ...` **➜ zapísať** (vloží sa pri vytváraní VM). Súbor `osv_honeypot` bez prípony je súkromný kľúč **(nikomu ho neposielajte)**.

### 2.3 MaxMind GeoLite (krajina podľa IP adresy)

1. Vytvoriť účet: https://www.maxmind.com/en/create-account → vyplniť formulár a odoslať.
2. V e-maile od MaxMind kliknúť na odkaz, nastaviť heslo a prihlásiť sa.
3. Aktivovať bezplatnú licenciu GeoLite: v ľavom menu v časti **GeoIP / GeoLite** → **GeoLite signup** → vyplniť krátky formulár (účel použitia napr. *personal / educational*) a odoslať.
4. V ľavom menu v časti **Account** → **Manage license keys**. Na stránke je **Account ID** (číslo, zobrazené aj v nadpise *Account (ID: …)*) **➜ zapísať**.
5. **Generate new license key** → popis napr. `osv-honeypot` → **Confirm**.
6. Zobrazí sa **License key** (dlhý reťazec) **➜ zapísať**. Celý kľúč sa zobrazí iba raz. Neskôr MaxMind ukazuje iba prvých 6 znakov. Ak ho stratíte, vygenerujte nový.

### 2.4 Telegram bot

1. V Telegrame vyhľadať **@BotFather** (oficiálny bot s modrou značkou) a otvoriť chat.
2. Vytvoriť bota – jedným z dvoch spôsobov:
   - **cez formulár:** vľavo dole tlačidlo **Open** → **Create a new bot** → vyplniť **Bot Name** (zobrazuje sa v chate, napr. `OSV Honeypot`), *About* (nepovinné) a **username** v poli `t.me/…` (musí končiť na `bot`, napr. `meno_honeypot_bot`) → **Create Bot**.
   - **príkazmi:** poslať `/newbot`, potom na otázky odpovedať menom bota a username.
3. BotFather zobrazí **token** v tvare `1234567890:AAH...` **➜ zapísať**. Ak ho nevidíte: v aplikácii BotFather (**Open**) vybrať bota → *API Token*, alebo poslať `/mybots` → vybrať bota → **API Token**. Token je ako heslo **nikam ho nezverejňujte (ani do Gitu)**.
4. Otvoriť chat s vaším botom (vyhľadať jeho username alebo odkaz `t.me/<username>`) a stlačiť **Start** (alebo napísať `/start`). Bez toho vám bot nemôže písať a nezistíte chat ID.
5. Voliteľne menu príkazov: @BotFather → `/setcommands` → vybrať bota → poslať:

   ```
   stats - Štatistika (1 deň, 7 dní, 30 dní)
   help - Zoznam príkazov
   ```

Chat ID (číslo vášho chatu s botom) sa zistí až na serveri v kroku 3.6.

> **Jeden token = jeden bežiaci bot.** Ak na inom serveri už beží bot s rovnakým tokenom, Telegram jednému z nich vracia chybu `409 Conflict`. 

### 2.5 Vaša verejná IP adresa

Na počítači, z ktorého sa budete pripájať, otvoriť v prehliadači https://ifconfig.me – zobrazené číslo **➜ zapísať**. Použije sa vo whiteliste CrowdSec, aby vás systém nikdy nezablokoval. Ak sa pripájate z inej siete (iný Wi-Fi, mobilné dáta), IP sa zmení – pozri *Riešenie problémov*.

## 3. Návod na inštaláciu

Každý krok končí kontrolou. Pokračujte až vtedy, keď kontrola prešla.

**Zástupné hodnoty v `< >`** (napr. `<IP>`, `<VAŠA_IP>`) treba vždy nahradiť skutočnou hodnotou **vrátane odstránenia znakov `<` a `>`**. **Zápis `<IP>`** znamená **verejnú IP adresu vašej VM** – nájdete ju v portáli Azure na stránke VM → **Overview** → **Public IP address** (napr. `158.158.38.222`).

### 3.1 Virtuálny počítač v Azure

V portáli Azure (portal.azure.com) do vyhľadávania napísať *Virtual machines* → **Create** → **Virtual machine**. Formulár má viac kariet (záložiek). Nastaviť:

| Záložka | Nastavenie | Hodnota |
|---|---|---|
| **Basics** | Subscription | vaše predplatné (napr. *Azure for Students*) |
| Basics | Resource group | *Create new*, napr. `rg-osv-honeypot` |
| Basics | Virtual machine name | napr. `osv-honeypot` |
| Basics | Region | región povolený pre predplatné (pre Azure for Students napr. **Spain Central**), pozri *Riešenie problémov* |
| Basics | Availability options | No infrastructure redundancy required |
| Basics | Security type | Trusted launch virtual machines |
| Basics | Image | Ubuntu Server 24.04 LTS – x64 Gen2 |
| Basics | Size | *See all sizes* → **Standard_B2ats_v2** (bezplatná, 2 vCPU, 1 GiB RAM) |
| Basics | Run with Azure Spot discount | **nezaškrtnúť** |
| Basics | Authentication type | SSH public key |
| Basics | Username | `azureuser` |
| Basics | SSH public key source | *Use existing public key* → vložiť celý riadok z `osv_honeypot.pub` |
| Basics | Public inbound ports | *Allow selected ports* → **SSH (22)** a **HTTP (80)** |
| **Disks** | OS disk size | **64 GiB (P6)** |
| Disks | OS disk type | Premium SSD |
| **Networking** | Virtual network, Public IP | ponechať predvolené (vytvoria sa nové) |
| Networking | NIC network security group | Basic |
| Networking | Delete public IP and NIC when VM is deleted | zaškrtnúť |
| **Management** | Auto-shutdown | **vypnuté** (pasca beží nepretržite) |

Ostatné záložky (Monitoring, Advanced, Tags) ponechať predvolené. Potom **Review + create** → skontrolovať súhrn → **Create**. Po dokončení (*Your deployment is complete*) → **Go to resource** a zapísať **Public IP address**.

Pridať pravidlo pre skutočný SSH: na stránke VM v ľavom menu **Networking** → **Network settings** → v časti **Rules** tlačidlo **Create port rule** → **Inbound port rule**: Source *Any*, Destination port ranges `22222`, Protocol *TCP*, Action *Allow*, Priority `350` (ľubovoľné číslo, ktoré ešte nepoužíva iné pravidlo), Name `Allow-SSH-22222` → **Add**.

**Kontrola:** v **Rules → Inbound port rules** sú pravidlá pre porty 22, 80 a 22222. Prihlásenie z PowerShellu (`<IP>` = Public IP address z Overview):

```powershell
ssh -i $env:USERPROFILE\.ssh\osv_honeypot azureuser@<IP>
```

### 3.2 Zabezpečenie skutočného SSH (presun na port 22222)

Port 22 musí byť voľný pre pascu. Skutočný SSH bude počúvať na porte 22222 a prijímať iba kľúče. **Pôvodné SSH okno nezatvárajte, kým neoveríte nové prihlásenie.**

```bash
sudo tee /etc/ssh/sshd_config.d/00-hardening.conf > /dev/null <<'EOF'
Port 22222
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
EOF
sudo sshd -t
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket
sudo ss -tlnp | grep -E ':22 |:22222 '
```

Ubuntu 24.04 spúšťa SSH cez systemd socket, preto je potrebný `daemon-reload` a reštart `ssh.socket`.

**Kontrola:** `ss` ukazuje iba port 22222. V **novom** okne PowerShellu:

```powershell
ssh -i $env:USERPROFILE\.ssh\osv_honeypot -p 22222 azureuser@<IP>
```

Voliteľne skratka – v PowerShelli (namiesto `<IP>` doplniť IP adresu VM):

```powershell
Add-Content -Path $env:USERPROFILE\.ssh\config -Encoding ascii -Value @"

Host osv
    HostName <IP>
    User azureuser
    Port 22222
    IdentityFile ~/.ssh/osv_honeypot
    LocalForward 3000 localhost:3000
"@
Get-Content $env:USERPROFILE\.ssh\config
```

Príkaz pridá blok na koniec súboru `.ssh\config` a zároveň sa otvorí tunel ku Grafane. 
Potom stačí namiesto `ssh -i $env:USERPROFILE\.ssh\osv_honeypot azureuser@<IP>` používať `ssh osv`.

### 3.3 Príprava systému

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y jq git
sudo timedatectl set-timezone Europe/Bratislava
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
sudo reboot
```

Swap je potrebný. VM má iba ~830 MiB použiteľnej RAM. Firewall `ufw` nezapínajte (filtrovanie robí NSG, Docker pravidlá ufw aj tak obchádza).

**Kontrola** (po opätovnom prihlásení): `free -h` ukazuje Swap 2.0Gi, `sudo ufw status` → `inactive`.

### 3.4 Docker

```bash
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker $USER
exit
```

Po `exit` sa znova prihlásiť (aby sa uplatnila skupina `docker`).

**Kontrola:**

```bash
docker run --rm hello-world
docker compose version
systemctl is-enabled docker      # enabled
```

**Ochrana pred automatickými aktualizáciami.** Ubuntu inštaluje bezpečnostné aktualizácie automaticky (ráno okolo 6:00). Po aktualizácii systémových knižníc (napr. `libc6`) nástroj `needrestart` sám reštartuje služby, ktoré ich používajú – vrátane `containerd`. Docker potom stratí spojenie so svojimi kontajnermi: tie sa javia ako bežiace (`Up`), no v skutočnosti nefungujú. Dve nastavenia tomu zabránia:
 
```bash
printf '%s\n' '$nrconf{override_rc}{qr(^containerd)} = 0;' '$nrconf{override_rc}{qr(^docker)} = 0;' | sudo tee /etc/needrestart/conf.d/50-osv-docker.conf 
echo '{ "live-restore": true }' | sudo tee /etc/docker/daemon.json
sudo systemctl restart containerd docker
```

**Kontrola:**

```bash
docker info --format 'LiveRestore={{.LiveRestoreEnabled}}' # LiveRestore=true
```

Bezpečnostné aktualizácie sa inštalujú ďalej, Docker a `containerd` novú knižnicu načítajú pri najbližšom reštarte servera.

### 3.5 Stiahnutie repozitára

```bash
git clone https://github.com/K-khmylov/osv-honeypot-public.git ~/osv-honeypot
cd ~/osv-honeypot
```

Repozitár musí byť v `~/osv-honeypot` (z názvu priečinka vychádzajú názvy Docker volumes, ktoré používa zálohovací skript).

**Kontrola:** `ls` ukazuje `docker-compose.yml`, `README.md`, priečinky `cowrie`, `bot`, …

### 3.6 Tajomstvá a vlastná IP

Najprv si pripravte všetkých šesť hodnôt, až potom ich zapíšte do súborov. Väčšinu ste získali už v kapitole 2.

**a) Zozbieranie hodnôt**

| # | Hodnota | Ako ju získať |
|---|---|---|
| 1 | heslo do Grafany | na serveri: `openssl rand -base64 18` (alebo vlastné silné heslo) |
| 2 | MaxMind Account ID | krok 2.3 |
| 3 | MaxMind License key | krok 2.3 |
| 4 | token Telegram bota | krok 2.4 |
| 5 | Telegram chat ID | zistí sa teraz, pozri nižšie |
| 6 | vaša verejná IP | krok 2.5 |

**Chat ID**: botovi v Telegrame napíšte `/start`, potom na serveri vložte svoj token (hodnota 4) do premennej – **bez znakov `<` a `>`**, v apostrofoch:

```bash
TOKEN='1234567890:AAH...'
curl -s "https://api.telegram.org/bot$TOKEN/getUpdates" | jq '.ok, .description, [.result[]?.message.chat.id]'
```

Ako čítať výsledok:

- `true`, `null` a číslo v hranatých zátvorkách, napr. `[ 123456789 ]` – toto číslo je **chat ID**.
- `true`, `null`, `[]` – bot zatiaľ nedostal správu: napíšte mu `/start` a príkaz zopakujte.
- `false` a text `Unauthorized` / `Not Found` – token je zle skopírovaný (chýba časť, je navyše medzera alebo znaky `<` `>`).

**b) Súbor `.env`**

```bash
cp .env.example .env
nano .env
```

Nahradiť každé `change_me` (bez medzier okolo `=`), uložiť **Ctrl+O**, **Enter**, zavrieť **Ctrl+X**:

```
GRAFANA_ADMIN_PASSWORD=<hodnota 1>
GEOIPUPDATE_ACCOUNT_ID=<hodnota 2>
GEOIPUPDATE_LICENSE_KEY=<hodnota 3>
TELEGRAM_BOT_TOKEN=<hodnota 4>
TELEGRAM_CHAT_ID=<hodnota 5>
```

**c) Whitelist CrowdSec** – IP adresy, ktoré sa nikdy nezablokujú. Bez vašej IP by vás CrowdSec po teste pasce zablokoval na skutočnom SSH (`<VAŠA_IP>` = hodnota 6):

```bash
sed "s/203.0.113.10/<VAŠA_IP>/" crowdsec/whitelist.yaml.example > crowdsec/whitelist.yaml
cat crowdsec/whitelist.yaml
```

Súbory `.env` a `crowdsec/whitelist.yaml` nie sú súčasťou repozitára (`.gitignore`) – každý server má vlastné.

**Kontrola:**

```bash
grep -c change_me .env                       # 0
docker compose config --quiet && echo OK     # OK
```

### 3.7 Spustenie služieb

Najprv stiahnuť databázu GeoIP (Alloy ju potrebuje pri štarte), potom spustiť všetko:

```bash
docker compose up -d geoipupdate
sleep 30
docker run --rm -v osv-honeypot_geoip-data:/data alpine ls -lh /data
docker compose up -d --build
sleep 60
docker compose ps
```

**Kontrola:**

- výpis tretieho príkazu (`docker run … ls -lh /data`) obsahuje súbor `GeoLite2-City.mmdb` s veľkosťou ~50 MB. Tento príkaz spustí dočasný kontajner, pripojí doň volume s databázou GeoIP ako priečinok `/data` a vypíše jeho obsah. Ak je výpis prázdny, počkajte ešte chvíľu a príkaz zopakujte. Ak súbor ani potom nie je, pozri `docker compose logs geoipupdate` (zvyčajne chybné údaje MaxMind v `.env`).
- všetky kontajnery majú stav `Up` (žiadny `Restarting`).
- `curl -s localhost:3100/ready` → `ready`.
- do Telegramu prišlo „🟢 Honeypot bot spustený“.
- v prehliadači na vašom počítači `http://<IP>/wp-login.php` (`<IP>` = verejná IP VM, tá istá ako pri `ssh`) sa zobrazí prihlasovacia stránka WordPress.

### 3.8 CrowdSec firewall bouncer (na hostiteľovi)

CrowdSec v kontajneri iba rozhoduje. IP adresy v iptables blokuje bouncer, ktorý beží priamo na hostiteľovi.

```bash
docker exec crowdsec cscli bouncers add host-firewall-bouncer
```

Príkaz vypíše API kľúč (zobrazí sa iba raz). Inštalácia bouncera:

```bash
curl -s https://install.crowdsec.net | sudo sh
sudo apt install -y crowdsec-firewall-bouncer-iptables
```

Hlásenie *cscli/crowdsec is not present, please set the API key manually* je očakávané (CrowdSec beží v kontajneri). Konfigurácia:

```bash
sudo nano /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
```

Nastaviť:

```yaml
api_url: http://127.0.0.1:8080/
api_key: <kľúč z príkazu cscli bouncers add>
```

a skontrolovať, že v `iptables_chains` je aktívny iba `- INPUT` (`FORWARD` a `DOCKER-USER` zakomentované). Potom:

```bash
sudo systemctl restart crowdsec-firewall-bouncer
```

**Kontrola:**

```bash
systemctl status crowdsec-firewall-bouncer --no-pager   # active (running)
docker exec crowdsec cscli bouncers list                # bouncer je ✔️
sudo iptables -L INPUT -n --line-numbers | head -n 4    # 1. riadok: CROWDSEC_CHAIN
```

Po 10–15 minútach (CrowdSec si medzitým stiahne komunitný zoznam útočníkov a prvé boty skúsia pascu):

```bash
sudo ipset list -n                                       # crowdsec-blacklists-*
docker exec crowdsec cscli decisions list -a | head      # zablokované IP
```

Tesne po inštalácii môže byť výstup `ipset` prázdny (je to normálne).

### 3.9 Automatické zálohovanie

```bash
sed "s#/home/azureuser/osv-honeypot#$HOME/osv-honeypot#" scripts/osv-backup.service | sudo tee /etc/systemd/system/osv-backup.service > /dev/null
sudo cp scripts/osv-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now osv-backup.timer
sudo systemctl start osv-backup.service
```

Prvý príkaz prispôsobí cestu k skriptu vášmu domovskému priečinku.

**Kontrola:** `journalctl -u osv-backup.service -n 5 --no-pager` obsahuje `Backup OK`, do Telegramu prišlo „💾 Záloha OK“, `systemctl list-timers osv-backup.timer` ukazuje najbližšie spustenie.

### 3.10 Dashboard v Grafane

Grafana nie je dostupná z internetu, počúva iba vnútri servera (`127.0.0.1:3000`). Pripája sa k nej cez **SSH tunel**: prehliadač na vašom počítači otvorí `localhost:3000` a SSH spojenie túto komunikáciu zašifrovane prenesie na port 3000 servera.

1. Na **vlastnom počítači** otvoriť nové okno PowerShellu a spustiť (`<IP>` = verejná IP VM):

   ```powershell
   ssh -i $env:USERPROFILE\.ssh\osv_honeypot -p 22222 -L 3000:localhost:3000 azureuser@<IP>
   ```

   Ak ste si v kroku 3.2 vytvorili skratku, stačí `ssh osv` (tunel je v nej už nastavený). **Okno nechajte otvorené**, po jeho zatvorení sa tunel preruší.
2. V prehliadači otvoriť **http://localhost:3000**.
3. Prihlásiť sa: *Email or username* `admin`, *Password* = hodnota `GRAFANA_ADMIN_PASSWORD` (na serveri ju zobrazí `grep GRAFANA_ADMIN_PASSWORD ~/osv-honeypot/.env`).
4. V ľavom menu **Dashboards** → priečinok **Honeypot** → **Honeypot – útoky**.

Hneď po inštalácii môžu byť panely prázdne, dáta pribudnú s prvými útokmi (zvyčajne v priebehu minút až hodín). Časový rozsah sa mení vpravo hore (predvolene *Last 24 hours*).

| Problém | Riešenie |
|---|---|
| prehliadač: *This site can't be reached* | okno s tunelom je zatvorené, spustiť krok 1 znova |
| PowerShell: `bind [127.0.0.1]:3000: Address already in use` | port 3000 na počítači už používa iné okno s tunelom alebo iný program. Zatvoriť ho, alebo použiť `-L 3001:localhost:3000` a otvoriť `http://localhost:3001` |
| prihlásenie odmietnuté | heslo musí byť presne hodnota z `.env`. Ak ste `.env` zmenili až po prvom štarte Grafany, platí pôvodné heslo – zmena: `docker exec grafana grafana cli admin reset-admin-password <nové_heslo>` |

### 3.11 Záverečný test

1. Reštart servera: `sudo reboot`, po prihlásení `cd ~/osv-honeypot && docker compose ps` – všetko `Up`.
2. Test pasce z vlastného počítača:

   ```powershell
   ssh-keygen -R <IP>
   ssh -o PubkeyAuthentication=no root@<IP>
   ```

   (`ssh-keygen -R` odstráni starý odtlačok servera na porte 22, teraz tam odpovedá pasca s iným kľúčom). Heslo ľubovoľné okrem `root` a `123456`, vykonať napr. `uname -a` a `exit`. Do Telegramu príde „🔓 Prihlásenie do pasce“.
3. Grafana podľa kroku 3.10 – v paneli *Posledné príkazy útočníkov* je váš test z bodu 2.

## 4. Správa služieb

| Úloha | Príkaz |
|---|---|
| stav všetkých služieb | `docker compose ps` |
| spustenie / zastavenie | `docker compose start <služba>` / `docker compose stop <služba>` |
| reštart | `docker compose restart <služba>` |
| logy služby | `docker compose logs -f <služba>` |
| využitie pamäte | `docker stats --no-stream`, `free -h` |
| aktualizácia z Gitu | `git pull && docker compose up -d --build` |
| zablokované IP | `docker exec crowdsec cscli decisions list` |
| bouncer | `systemctl status crowdsec-firewall-bouncer`, `journalctl -u crowdsec-firewall-bouncer` |
| záloha | `systemctl list-timers osv-backup.timer`, `journalctl -u osv-backup.service` |

Názvy služieb: `cowrie`, `webtrap`, `loki`, `alloy`, `grafana`, `geoipupdate`, `crowdsec`, `bot`.

Automatický štart po reštarte systému: služba Docker je `enabled` a všetky kontajnery majú `restart: unless-stopped`. Bouncer a časovač zálohy sú systemd jednotky s `enable`.

Logy pascí priamo na disku:

```bash
LOG=$(docker volume inspect -f '{{ .Mountpoint }}' osv-honeypot_cowrie-log)/cowrie.json
sudo tail -f "$LOG" | jq -c '{timestamp, eventid, src_ip, username, password, input}'
```

Či kontajnery naozaj bežia (nielen stav `Up`, ale aj ich procesy):
 
```bash
for c in $(docker compose ps --services); do docker top $(docker compose ps -q $c) >/dev/null 2>&1 && echo "$c OK" || echo "$c CHYBA"; done
```

### Prístup ku Grafane

Grafana počúva iba na `127.0.0.1` a z internetu nie je dostupná. Honeypot server je cieľom útokov a Grafana by bola ďalším cieľom. Prístup je cez šifrovaný SSH tunel chránený kľúčom (postup v kroku **3.10**).

Panely dashboardu *Honeypot – útoky*:

| Rad | Panely |
|---|---|
| súhrn | Pripojenia, Unikátne IP, Prihlásenia do pasce, Zadané príkazy |
| geografia | Mapa útokov podľa krajín, Top krajiny |
| čas | Pokusy o prihlásenie v čase (úspešné / neúspešné) |
| SSH pasca | Top heslá, Top používateľské mená, Top príkazy, Posledné príkazy útočníkov |
| webová pasca | Najčastejšie cesty, Pokusy o prihlásenie |
| karanténa | Súbory v karanténe, Unikátne súbory, Zachytené súbory (kliknutím na SHA-256 sa otvorí VirusTotal), Posledné zachytené súbory |

Panel *Top príkazy* zoskupuje príkazy po normalizácii: náhodné hexadecimálne reťazce (12 a viac znakov) nahradí znakom `…` a príkaz skráti na 100 znakov. Boty, ktoré testujú, či nejde o honeypot, generujú v každej relácii nové náhodné značky (`check_6d1e38c9…`). Bez normalizácie by bol každý ich príkaz „iný“ a dotaz by prekročil limit Loki.

### Telegram bot

- upozornenia v reálnom čase:
  - 🔓 prihlásenie do pasce – IP, vlajka krajiny, účet, heslo a prvých 10 príkazov (pre jednu IP najviac raz za 30 minút),
  - ☣️ súbor uložený do pasce – zdroj (URL pri `wget`/`curl`, inak „príkaz v termináli“), SHA-256 a odkaz na VirusTotal,
  - 📈 nárast útokov – 50 a viac pokusov o prihlásenie za 10 minút,
- `/stats` – štatistika za 1 deň, 7 dní alebo 30 dní (prepínanie tlačidlami v jednej správe), `/help`,
- denný prehľad o 20:00,
- bot odpovedá iba na nastavený `TELEGRAM_CHAT_ID`.

### Ako bot počíta štatistiku

Bot nepoužíva Loki. Štatistiku si počíta sám z logov pascí. Po štarte načíta logy za posledných 31 dní (na serveri B2ats_v2 to trvá približne 1 – 3 minúty), potom priebežne pripočítava nové udalosti. Počty drží v pamäti, takže `/stats` odpovie okamžite aj za 30 dní a nezaťažuje server. Hodiny staršie ako 26 hodín sa zlučujú do celých dní, preto štatistika za 7 a 30 dní môže zahŕňať o niekoľko hodín viac.

### Zachytený malvér

Keď útočník v pasci stiahne súbor alebo napr. zapíše svoj kľúč do `~/.ssh/authorized_keys`, Cowrie súbor **nespustí**, iba ho uloží do volume `cowrie-dl` pod názvom podľa jeho SHA-256 a zapíše udalosť `cowrie.session.file_download`. Bot pošle upozornenie ☣️ s odkazom na VirusTotal.

Analýza:

1. **VirusTotal** – odkaz z Telegramu (alebo virustotal.com → *Search* → SHA-256). Vyhľadáva sa iba podľa hashu, súbor sa nikam nenahráva. Výsledok ukáže, koľko antivírusov súbor pozná a do akej rodiny malvéru patrí.
2. **Typ súboru na serveri** – bez spustenia:

   ```bash
   DL=$(docker volume inspect -f '{{ .Mountpoint }}' osv-honeypot_cowrie-dl)
   sudo ls -la "$DL"
   sudo file "$DL"/<SHA256>
   ```

3. **Čo útočník robil v relácii** – všetky udalosti relácie, v ktorej súbor vznikol:

   ```bash
   SID=$(sudo grep "<SHA256>" "$LOG" | head -n 1 | jq -r .session)
   sudo grep "\"$SID\"" "$LOG" | jq -c '{timestamp, eventid, input, url, outfile}'
   ```

Príklad z prevádzky: útočník z Hongkongu zapísal do pasce súbor `authorized_keys` (389 B). Zadné dvierka cez vlastný SSH kľúč, aby sa vedel vrátiť aj po zmene hesla. VirusTotal: **32/60** antivírusov, *trojan.shell/malkey* (kategórie trojan, miner). Na skutočnom serveri by takýto kľúč nefungoval: prihlásenie `root` je zakázané a súbor existuje iba v emulovanom systéme pasce.

Pravidlá: zachytené súbory **nikdy nespúšťať**, nekopírovať na vlastný počítač a nenahrávať na iné služby. Zálohovací skript ich zámerne vynecháva.

## 5. Zálohovanie a obnova

Skript `scripts/backup.sh` (spúšťa ho systemd časovač každý deň o 3:00):

1. na niekoľko sekúnd zastaví Grafanu a CrowdSec.
2. zbalí volumes `grafana-data`, `crowdsec-db`, `crowdsec-config`, `cowrie-log`, `webtrap-log` a súbor `.env`.
3. uloží archív do `/var/backups/osv-honeypot/` (práva `600`), zálohy staršie ako 7 dní vymaže.
4. pošle výsledok do Telegramu.

Nezálohuje sa:

- `loki-data` – sú to iba logy pascí preložené do formy na rýchle vyhľadávanie. Po strate ich Alloy znova načíta z `cowrie.json` a `webtrap.json`,
- `cowrie-dl` – malvér stiahnutý útočníkmi, zámerne sa nešíri do archívov.

### Obnova zo zálohy

Postup pre jeden volume, príklad Grafana (napr. po pokazení dashboardu alebo zabudnutom hesle):

```bash
sudo ls /var/backups/osv-honeypot/                                         # 1. dostupné zálohy, vybrať dátum
mkdir -p /tmp/restore
sudo tar xf /var/backups/osv-honeypot/backup_<DATUM>.tar -C /tmp/restore   # 2. rozbaliť archív
docker compose stop grafana                                                # 3. zastaviť službu
docker run --rm -v osv-honeypot_grafana-data:/data -v /tmp/restore:/backup alpine \
  sh -c "rm -rf /data/* && tar xzf /backup/grafana-data.tar.gz -C /data"    # 4. obnoviť volume
docker compose start grafana                                                # 5. spustiť službu
```

1. `<DATUM>` je časť názvu súboru zálohy, napr. `2026-11-15_0303`.
2. Archív obsahuje samostatné archívy pre každý volume (`grafana-data.tar.gz`, `crowdsec-db.tar.gz`, …) a súbor `env.backup`.
3. Služba sa zastaví, aby počas obnovy nezapisovala do svojej databázy.
4. Dočasný kontajner `alpine` pripojí volume Grafany ako `/data` a rozbalené archívy ako `/backup`, vymaže aktuálny obsah volume a rozbalí doň zálohu.
5. Grafana sa spustí s obnovenými dátami.

Iný volume sa obnoví rovnako, stačí zmeniť názov volume, archívu a služby (napr. `crowdsec-db` a `crowdsec`).

**Kópia mimo servera.** Záloha leží na tom istom disku ako dáta. Chráni pred chybou a poškodením dát, nie pred stratou celej VM. Kópiu stiahnete na vlastný počítač:

```bash
# na serveri: kópia zálohy do domovského priečinka (archív patrí používateľovi root)
sudo cp /var/backups/osv-honeypot/backup_<DATUM>.tar ~/ && sudo chown $USER ~/backup_<DATUM>.tar
```

```powershell
# na vlastnom počítači (PowerShell): stiahnutie cez SSH do aktuálneho priečinka
scp -P 22222 -i $env:USERPROFILE\.ssh\osv_honeypot azureuser@<IP>:~/backup_<DATUM>.tar .
```

Archív obsahuje aj `.env` s heslami a tokenmi – uchovávajte ho bezpečne.

## 6. Riešenie problémov

| Problém | Riešenie |
|---|---|
| Azure: `RequestDisallowedByAzure` pri vytváraní VM | predplatné povoľuje iba niektoré regióny. Zoznam: Cloud Shell (Bash) → `az policy assignment list --disable-scope-strict-match --query "[].parameters" -o json` |
| Azure: veľkosť je sivá, `NotAvailableForSubscription` | skúsiť iný povolený región alebo veľkosť Standard_B1s |
| SSH: `REMOTE HOST IDENTIFICATION HAS CHANGED` na porte 22 | na porte 22 je teraz pasca – `ssh-keygen -R <IP>` |
| strata prístupu po zmene SSH | z pôvodného okna zmazať `/etc/ssh/sshd_config.d/00-hardening.conf` a zopakovať reštart z 3.2 |
| `alloy` sa reštartuje | chýba databáza GeoIP – skontrolovať `docker compose logs geoipupdate` a údaje MaxMind v `.env` |
| kontajnery sú `Up`, no nereagujú (bot mlčí, `docker exec` hlási `task … not found`, `docker compose up` hlási `container with given ID already exists`) | Docker stratil spojenie s `containerd`, zvyčajne po automatickej aktualizácii. Riešenie: `sudo reboot` (vyčistí zvyšky starých kontajnerov). Prevencia: nastavenia v kroku 3.4 |
| `crowdsec` sa reštartuje | `docker compose logs crowdsec \| tail -n 40` |
| `/stats` dlho odpovedá | bot po štarte načítava logy za 31 dní. Priebeh: `docker compose logs bot \| grep Štatistika`. Ak riadok „Štatistika načítaná…“ nepríde ani po 10 minútach, skontrolovať `docker compose logs bot` a `docker stats --no-stream telegram-bot` (limit pamäte 128 MB) |
| v logu bota je hneď po štarte `Telegram error: … Temporary failure in name resolution` | sieť (DNS) kontajnera ešte nebola pripravená. Bot správu o štarte skúsi poslať znova; ak je v logu neskôr „Telegram spojenie OK“, všetko funguje |
| `docker compose up -d --build` skončí chybou `DeadlineExceeded` alebo `failed to list workers` | serveru chýba pamäť na zostavenie image. Pred zostavením dočasne zastaviť najväčšie služby: `docker compose stop loki grafana alloy && docker compose build bot && docker compose up -d`. Ak sa zmenil iba `bot/bot.py`, dá sa nahrať do bežiaceho kontajnera bez zostavenia: `docker cp bot/bot.py telegram-bot:$(docker inspect -f '{{.Config.WorkingDir}}' telegram-bot)/bot.py && docker restart telegram-bot` – zmena vydrží reštart, ale pri ďalšom `docker compose up --build` sa použije súbor z repozitára |
| bot neposiela správy / `409 Conflict` | s rovnakým tokenom beží iný bot; diagnostika: `docker compose logs bot` |
| panel v Grafane ukazuje chybu „maximum of series“ | príliš veľa rôznych hodnôt v dotaze. *Top príkazy* to rieši normalizáciou (kap. 4), pri inom paneli zvýšiť `max_query_series` v `loki/loki-config.yaml` |
| tabuľka v Grafane neukazuje najväčšie hodnoty | cache výsledkov Loki vrátila neúplný výsledok. V `loki/loki-config.yaml` je preto cache vypnutá (`query_range: cache_results: false`). Ak sa to stane v staršej inštalácii, pomôže `docker compose restart loki` a obnovenie stránky |
| vlastná IP sa zmenila / CrowdSec zablokoval administrátora | vytvoriť znova `crowdsec/whitelist.yaml` (3.6), `docker compose restart crowdsec`, `docker exec crowdsec cscli decisions delete --ip <IP>` (cez Azure Serial console, ak SSH nefunguje) |
| `docker compose` hlási chýbajúci `crowdsec/whitelist.yaml` | súbor sa vytvára v kroku 3.6 |

## 7. Štruktúra repozitára

```
osv-honeypot/
├── docker-compose.yml            # definícia všetkých služieb
├── .env.example                  # šablóna tajomstiev (bez hodnôt)
├── cowrie/etc/                   # cowrie.cfg (vypnutý SSH forwarding), userdb.txt (koho pasca „pustí“)
├── webtrap/                      # vlastná webová pasca (app.py, Dockerfile)
├── alloy/config.alloy            # zber logov, GeoIP, odosielanie do Loki
├── loki/loki-config.yaml         # úložisko, retencia 30 dní
├── grafana/provisioning/         # dátový zdroj Loki a dashboard (automaticky)
├── crowdsec/                     # vlastné parsery, scenár, šablóna whitelistu
├── bot/                          # Telegram bot (bot.py, Dockerfile)
└── scripts/                      # backup.sh, systemd service a timer
```

## 8. Bezpečnosť

- skutočný SSH: port 22222, iba kľúče, zákaz prihlásenia `root`.
- Grafana, Loki a API CrowdSec sú dostupné iba lokálne (`127.0.0.1`), prístup cez SSH tunel.
- pasce sú sieťovo oddelené od interných služieb, kontajnery majú obmedzenú pamäť (`mem_limit`), vlastné služby bežia pod používateľom `nobody`.
- v Cowrie je vypnutý SSH forwarding – útočník nemôže pascu použiť ako proxy na útoky na iné servery (pokusy sa iba zaznamenajú).
- súbory stiahnuté útočníkmi sa nikdy nespúšťajú, ležia v karanténe (`cowrie-dl`), analyzujú sa iba podľa hashu a nezálohujú sa.
- tajomstvá (`.env`) a IP administrátora (`crowdsec/whitelist.yaml`) nie sú v repozitári, v Gite sú iba šablóny.
- verzie obrazov sú pevne určené kvôli opakovateľnému nasadeniu.

## 9. Splnenie požiadaviek zadania

| Požiadavka | Riešenie |
|---|---|
| Kontajnerizácia / virtualizácia | Azure VM + Docker kontajnery (docker compose) |
| Prakticky využiteľná služba | zachytávanie a analýza útokov a malvéru, ochrana skutočného servera |
| Vlastná konfigurácia | parsery a scenár CrowdSec, pipeline Alloy, dashboard, kód bota a webovej pasce |
| Dostupnosť cez sieť | SSH (22), HTTP (80), Grafana cez SSH tunel, Telegram |
| Automatický štart | `restart: unless-stopped`, systemd jednotky |
| Správa a logy | `docker compose`, `systemctl`, `journalctl` |
| Uchovanie dát | named volumes, retencia Loki 30 dní |
| Rozširujúce funkcionality | monitorovanie, automatizácia, komunikácia medzi službami, autentifikácia (bot, Grafana), automatické zálohovanie, detekcia malvéru (VirusTotal) |
| Opätovné spustenie podľa dokumentácie | tento README, pevné verzie, provisioning |
