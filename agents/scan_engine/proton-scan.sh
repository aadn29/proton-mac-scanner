#!/bin/bash
# =============================================================================
# PROTON MAIL - MAC DIAGNOSTIC TOOL v1.0.0
# Proton AG (c) 2026 -- Tous droits reserves
# =============================================================================
# Outil de diagnostic securise pour environnements macOS.
# Acces reserve aux professionnels habilites sous accord du 
# Centre de Cybercriminalite de la Gendarmerie (CCG).
#
# Usage : ./proton-scan.sh [options]
#   --output <dir>  : Repertoire de sortie personnalise
#   --encrypt       : Chiffrement ZIP avec mot de passe
#   --case-id <id>  : Identifiant de cas/dossier
# =============================================================================

set -euo pipefail

# =============================================================================
# CONSTANTES ET CONFIGURATION
# =============================================================================

readonly SCRIPT_VERSION="1.0.0"
readonly SCRIPT_NAME="proton-scan.sh"
readonly PROTON_HASH="9d279a2697e5e1be75e75b38060095de4f6234a559ab6d975501edf8f6133404"
readonly MAX_AUTH_ATTEMPTS=3
readonly MAX_GREP_SIZE=1048576  # 1Mo
readonly MAX_COPY_SIZE=102400    # 100Ko
readonly LOCKFILE="${HOME}/.proton_scan.lock"
readonly TIMESTAMP=$(date +%Y%m%d_%H%M%S)
readonly REPORT_DATE=$(date +"%Y-%m-%d %H:%M:%S")

# Repertoire de sortie
OUTPUT_DIR=""
ENCRYPT_ZIP=false
CASE_ID="NON-SPECIFIE"
REPORT_FILE=""
CASE_JSON=""

# Compteurs pour le rapport
SCAN_STATUS=()
SCAN_RESULTS=()
SCAN_START_TIMES=()
SCAN_END_TIMES=()

# Liste BIP39 (2048 mots) - abregee pour le script, verification par regex
readonly BIP39_WORDS="abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze brook broom brother brown brush bubble bucket budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm connect control cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dump during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field fierce fight figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze gear general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left legal legend leisure lemon lend length lens leopard lesson letter level liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice niche night nine noble noise nominee noodle noon normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge pocket poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quiet quilt quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satoshi satisfy sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shark sharp shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister sit six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim sling slipper slush small smart smile smoke smooth snack snake snow soap soccer social sock soda sofa soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist type typical ugly umbrella unable unaware uncle under undo unfair unfold unhappy uniform union unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual visa visit visual vital vivid vocal voice volcano volume vote voyage wage wagon waist wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird west whale wheat wheel when where whip whisper wide width wife wild will win window wine wing winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo"

# =============================================================================
# COULEURS
# =============================================================================

readonly C_RESET='\033[0m'
readonly C_GREEN='\033[0;32m'
readonly C_RED='\033[0;31m'
readonly C_YELLOW='\033[1;33m'
readonly C_CYAN='\033[0;36m'
readonly C_MAGENTA='\033[0;35m'
readonly C_BOLD='\033[1m'
readonly C_DIM='\033[2m'

# =============================================================================
# FONCTIONS UTILITAIRES
# =============================================================================

print_green()  { echo -e "${C_GREEN}$*${C_RESET}"; }
print_red()    { echo -e "${C_RED}$*${C_RESET}"; }
print_yellow() { echo -e "${C_YELLOW}$*${C_RESET}"; }
print_cyan()   { echo -e "${C_CYAN}$*${C_RESET}"; }
print_magenta(){ echo -e "${C_MAGENTA}$*${C_RESET}"; }
print_bold()   { echo -e "${C_BOLD}$*${C_RESET}"; }
print_dim()    { echo -e "${C_DIM}$*${C_RESET}"; }

log_info()    { print_cyan   "[INFO] $*"; }
log_success() { print_green  "[OK] $*"; }
log_warn()    { print_yellow "[WARN] $*"; }
log_error()   { print_red    "[ERROR] $*"; }
log_section() { print_magenta "$*"; }

# Barre de progression
show_progress() {
    local current=$1
    local total=$2
    local width=40
    local percentage=$((current * 100 / total))
    local filled=$((current * width / total))
    local empty=$((width - filled))
    printf "\r  ["
    printf "%${filled}s" | tr ' ' '='
    printf "%${empty}s" | tr ' ' '-'
    printf "] %3d%% (%d/%d)" "$percentage" "$current" "$total"
}

# Gestion du lockfile
check_lockfile() {
    if [[ -f "$LOCKFILE" ]]; then
        local pid
        pid=$(cat "$LOCKFILE" 2>/dev/null) || pid="inconnu"
        log_error "Un scan est deja en cours (PID: $pid)"
        log_info "Fichier lock: $LOCKFILE"
        log_info "Supprimez le fichier si le scan precedent s'est termine anormalement."
        exit 1
    fi
    echo $$ > "$LOCKFILE"
}

remove_lockfile() {
    [[ -f "$LOCKFILE" ]] && rm -f "$LOCKFILE"
}

# Nettoyage a la sortie
cleanup() {
    local exit_code=$?
    remove_lockfile
    if [[ $exit_code -ne 0 ]]; then
        log_warn "Script termine avec le code: $exit_code"
    fi
}
trap cleanup EXIT INT TERM

# Securite : verifier qu'un chemin est sous le home ou tmp (pas de systeme)
is_safe_path() {
    local path="$1"
    [[ "$path" == "${HOME}"* ]] || [[ "$path" == "/tmp"* ]] || [[ "$path" == "/Users"* ]]
}

# Creer un repertoire de sortie securise
init_output_dir() {
    if [[ -z "$OUTPUT_DIR" ]]; then
        OUTPUT_DIR="${HOME}/ProtonDiagnostic_Reports/${TIMESTAMP}"
    fi
    mkdir -p "$OUTPUT_DIR"
    mkdir -p "$OUTPUT_DIR/extracted"
    CASE_JSON="${OUTPUT_DIR}/case_summary.json"
    REPORT_FILE="${OUTPUT_DIR}/ProtonDiagnostic_Report_${TIMESTAMP}.txt"
    log_info "Repertoire de sortie: $OUTPUT_DIR"
}

# Ecrire dans le rapport
write_report() {
    echo "$*" >> "$REPORT_FILE"
}

write_report_raw() {
    cat >> "$REPORT_FILE"
}

# =============================================================================
# BANNIERE
# =============================================================================

show_banner() {
    echo ""
    print_magenta "======================================================================="
    print_magenta "  PROTON MAIL - MAC DIAGNOSTIC TOOL                                   "
    print_magenta "  Version ${SCRIPT_VERSION} | Proton AG (c) 2026                         "
    print_magenta "  ------------------------------------------------------------------- "
    print_magenta "  Outil de diagnostic securise - Acces reserve aux professionnels      "
    print_magenta "  habilites sous accord du Centre de Cybercriminalite (CCG)            "
    print_magenta "======================================================================="
    echo ""
}

# =============================================================================
# AUTHENTIFICATION
# =============================================================================

authenticate_user() {
    print_bold "Authentification requise"
    print_dim "Cet outil est reserve aux professionnels habilites sous accord CCG."
    echo ""

    local attempt=0
    while [[ $attempt -lt $MAX_AUTH_ATTEMPTS ]]; do
        attempt=$((attempt + 1))
        printf "  Code d'acces (essai %d/%d): " "$attempt" "$MAX_AUTH_ATTEMPTS"
        local input_code
        read -s input_code
        echo ""

        # Hash SHA-256 de l'input
        local input_hash
        input_hash=$(echo -n "$input_code" | shasum -a 256 | awk '{print $1}')

        if [[ "$input_hash" == "$PROTON_HASH" ]]; then
            echo ""
            log_success "Authentification confirmee - Acces professionnel autorise"
            echo ""
            return 0
        else
            log_error "Code invalide"
        fi
    done

    echo ""
    log_error "Acces refuse - Contactez le support Proton"
    exit 1
}

# =============================================================================
# PARSING DES ARGUMENTS
# =============================================================================

parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --output)
                OUTPUT_DIR="$2"
                shift 2
                ;;
            --encrypt)
                ENCRYPT_ZIP=true
                shift
                ;;
            --case-id)
                CASE_ID="$2"
                shift 2
                ;;
            --help|-h)
                show_help
                exit 0
                ;;
            *)
                log_error "Argument inconnu: $1"
                show_help
                exit 1
                ;;
        esac
    done
}

show_help() {
    cat << 'EOF'
Usage: ./proton-scan.sh [options]

Options:
  --output <dir>   Repertoire de sortie personnalise
  --encrypt        Chiffrement ZIP avec mot de passe
  --case-id <id>   Identifiant de cas/dossier
  --help, -h       Afficher cette aide

Exemples:
  ./proton-scan.sh
  ./proton-scan.sh --case-id CCG-2026-042
  ./proton-scan.sh --output ~/Scans --encrypt --case-id AFFAIRE-123
EOF
}

# =============================================================================
# INIT RAPPORT
# =============================================================================

init_report() {
    local hostname
    local user
    hostname=$(hostname 2>/dev/null || echo "inconnu")
    user=$(whoami 2>/dev/null || echo "inconnu")

    cat > "$REPORT_FILE" << EOF
================================================================================
   ____  ____   ___  _____ ___  _   _       __  __    _    ____  ____  _   _
  |  _ \|  _ \ / _ \|_   _/ _ \| \ | |     |  \/  |  / \  |  _ \|  _ \| | | |
  | |_) | |_) | | | | | || | | |  \| |_____| |\/| | / _ \ | |_) | | | | | | |
  |  __/|  _ <| |_| | | || |_| | |\  |_____| |  | |/ ___ \|  __/| |_| | |_| |
  |_|   |_| \_\\___/  |_| \___/|_| \_|     |_|  |_/_/   \_\_|   |____/ \___/

                     MAC DIAGNOSTIC TOOL v${SCRIPT_VERSION}
                         Proton AG (c) 2026
================================================================================

METADONNEES DU SCAN
-------------------
Date/Heure     : ${REPORT_DATE}
Hostname       : ${hostname}
Utilisateur    : ${user}
Case ID        : ${CASE_ID}
Version outil  : ${SCRIPT_VERSION}
Repertoire     : ${OUTPUT_DIR}
Options        : $(if $ENCRYPT_ZIP; then echo "ZIP chiffre"; else echo "Standard"; fi)

================================================================================
RESUME DES RESULTATS
================================================================================

EOF

    # Initialiser case_summary.json
    cat > "$CASE_JSON" << EOF
{
  "tool": "proton-scan.sh",
  "version": "${SCRIPT_VERSION}",
  "timestamp": "${REPORT_DATE}",
  "hostname": "${hostname}",
  "user": "${user}",
  "case_id": "${CASE_ID}",
  "output_dir": "${OUTPUT_DIR}",
  "encrypted": ${ENCRYPT_ZIP},
  "scans": []
}
EOF
}

# =============================================================================
# EXECUTION DES SCANS
# =============================================================================

run_scan() {
    local scan_num=$1
    local scan_name=$2
    local scan_func=$3

    local padded_num
    padded_num=$(printf "%02d" "$scan_num")

    echo ""
    log_section "======================================================================"
    log_section "  [${padded_num}/20] ${scan_name}"
    log_section "======================================================================"

    local start_time
    start_time=$(date +%s)
    SCAN_START_TIMES[$scan_num]=$start_time

    local result=""
    local status="COMPLETED"

    if $scan_func "$OUTPUT_DIR" "$REPORT_FILE"; then
        status="COMPLETED"
        log_success "Scan [${padded_num}/20] termine avec succes"
    else
        status="ERROR"
        log_error "Scan [${padded_num}/20] a rencontre des erreurs"
    fi

    local end_time
    end_time=$(date +%s)
    SCAN_END_TIMES[$scan_num]=$end_time
    local duration=$((end_time - start_time))

    SCAN_STATUS[$scan_num]="$status"

    # Ajouter au rapport
    local separator="--------------------------------------------------------------------------------"
    {
        echo ""
        echo "[${padded_num}/20] ${scan_name}"
        echo "Statut  : ${status}"
        echo "Duree   : ${duration}s"
        echo "${separator}"
    } >> "$REPORT_FILE"
}

# =============================================================================
# FONCTIONS DE SCAN - ZONE 01 : INFOS SYSTEME
# =============================================================================

scan_01_system_info() {
    local out_dir=$1
    local report=$2

    log_info "Collecte des informations systeme..."

    {
        echo "--- Version macOS ---"
        sw_vers 2>/dev/null || echo "Non disponible"
        echo ""
        echo "--- Utilisateur ---"
        whoami 2>/dev/null || echo "Non disponible"
        echo ""
        echo "--- Hostname ---"
        hostname 2>/dev/null || echo "Non disponible"
        echo ""
        echo "--- Interfaces reseau ---"
        ifconfig 2>/dev/null | grep -E "^(en|lo|utun|awdl)" || echo "Non disponible"
        echo ""
        echo "--- Adresses IP ---"
        ifconfig 2>/dev/null | grep "inet " | grep -v "127.0.0.1" || echo "Non disponible"
        echo ""
        echo "--- Date et heure systeme ---"
        date 2>/dev/null || echo "Non disponible"
        echo ""
        echo "--- Uptime ---"
        uptime 2>/dev/null || echo "Non disponible"
        echo ""
        echo "--- Modele hardware ---"
        system_profiler SPHardwareDataType 2>/dev/null | grep -E "(Model Identifier|Processor|Memory|Serial)" || echo "Non disponible"
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 02 : KEYCHAIN
# =============================================================================

scan_02_keychain() {
    local out_dir=$1
    local report=$2

    log_info "Analyse du Keychain..."

    {
        echo "--- Liste des keychains ---"
        security list-keychains 2>/dev/null || echo "Non disponible"
        echo ""
        echo "--- Recherche de mots de passe generiques (proton) ---"
        security find-generic-password -s "proton" 2>/dev/null || echo "Aucun mot de passe 'proton' trouve"
        security find-generic-password -s "protonmail" 2>/dev/null || echo "Aucun mot de passe 'protonmail' trouve"
        echo ""
        echo "--- Dump du keychain (filtre proton) ---"
        security dump-keychain -d 2>/dev/null | grep -i "proton" || echo "Aucune entree 'proton' dans le keychain"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 03 : FICHIERS PGP/PROTON
# =============================================================================

scan_03_pgp_files() {
    local out_dir=$1
    local report=$2

    log_info "Recherche de fichiers PGP/Proton..."

    {
        echo "--- Fichiers .asc ---"
        find /Users -name "*.asc" -type f 2>/dev/null | head -50 || echo "Aucun fichier .asc trouve"
        echo ""
        echo "--- Fichiers .gpg ---"
        find /Users -name "*.gpg" -type f 2>/dev/null | head -50 || echo "Aucun fichier .gpg trouve"
        echo ""
        echo "--- Fichiers .pgp ---"
        find /Users -name "*.pgp" -type f 2>/dev/null | head -50 || echo "Aucun fichier .pgp trouve"
        echo ""
        echo "--- Fichiers .pem ---"
        find /Users -name "*.pem" -type f 2>/dev/null | head -50 || echo "Aucun fichier .pem trouve"
        echo ""
        echo "--- Fichiers .key ---"
        find /Users -name "*.key" -type f 2>/dev/null | head -50 || echo "Aucun fichier .key trouve"
        echo ""
        echo "--- Fichiers .p12 ---"
        find /Users -name "*.p12" -type f 2>/dev/null | head -50 || echo "Aucun fichier .p12 trouve"
        echo ""
        echo "--- Fichiers contenant 'proton' ---"
        find /Users -iname "*proton*" -type f 2>/dev/null | head -50 || echo "Aucun fichier 'proton' trouve"
        echo ""
        echo "--- Fichiers contenant 'recovery' ---"
        find /Users -iname "*recovery*" -type f 2>/dev/null | head -50 || echo "Aucun fichier 'recovery' trouve"
        echo ""
        echo "--- Fichiers contenant 'seed' ---"
        find /Users -iname "*seed*" -type f 2>/dev/null | head -50 || echo "Aucun fichier 'seed' trouve"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 04 : SEED PHRASES BIP39
# =============================================================================

scan_04_seed_phrases() {
    local out_dir=$1
    local report=$2

    log_info "Recherche de seed phrases BIP39..."

    {
        echo "--- Recherche de patterns de seed phrases (12/24 mots) ---"
        # Regex pour detecter des phrases de 12 ou 24 mots connus BIP39
        local bip39_regex
        bip39_regex=$(echo "$BIP39_WORDS" | tr ' ' '|')

        for dir in "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads"; do
            if [[ -d "$dir" ]]; then
                echo "Recherche dans: $dir"
                find "$dir" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                    grep -oiE "(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})[[:space:]]+(${bip39_regex})" "$f" 2>/dev/null | head -5 | sed "s|^|  FICHIER: $f -> |" &
                done
                wait
            fi
        done

        echo ""
        echo "--- Recherche de fichiers contenant 'mnemonic' ou 'seed phrase' ---"
        grep -ri -a -l "mnemonic\|seed phrase\|recovery phrase\|private key" \
            "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads" \
            2>/dev/null | head -20 || echo "Aucun resultat"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 05 : APPS PROTON LOCALES
# =============================================================================

scan_05_proton_apps() {
    local out_dir=$1
    local report=$2

    log_info "Recherche d'applications Proton locales..."

    {
        echo "--- Dossiers Application contenant 'proton' ---"
        find /Applications -iname "*proton*" -maxdepth 2 2>/dev/null || echo "Aucune application Proton trouvee"
        find "${HOME}/Applications" -iname "*proton*" -maxdepth 2 2>/dev/null || echo ""
        echo ""

        echo "--- LocalStorage Brave (fichiers proton) ---"
        local brave_local="${HOME}/Library/Application Support/BraveSoftware/Brave-Browser/Default/Local Storage"
        if [[ -d "$brave_local" ]]; then
            find "$brave_local" -iname "*proton*" 2>/dev/null || echo "Aucun fichier LocalStorage Proton (Brave)"
        else
            echo "Brave LocalStorage non trouve"
        fi
        echo ""

        echo "--- LocalStorage Chrome (fichiers proton) ---"
        local chrome_local="${HOME}/Library/Application Support/Google/Chrome/Default/Local Storage"
        if [[ -d "$chrome_local" ]]; then
            find "$chrome_local" -iname "*proton*" 2>/dev/null || echo "Aucun fichier LocalStorage Proton (Chrome)"
        else
            echo "Chrome LocalStorage non trouve"
        fi
        echo ""

        echo "--- Contenu LocalStorage Brave (grep proton) ---"
        if [[ -d "$brave_local" ]]; then
            find "$brave_local" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                strings "$f" 2>/dev/null | grep -i "proton" | head -10 | sed "s|^|  $f: |"
            done
        fi
        echo ""

        echo "--- Contenu LocalStorage Chrome (grep proton) ---"
        if [[ -d "$chrome_local" ]]; then
            find "$chrome_local" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                strings "$f" 2>/dev/null | grep -i "proton" | head -10 | sed "s|^|  $f: |"
            done
        fi
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 06 : NOTES ET BROUILLONS
# =============================================================================

scan_06_notes_drafts() {
    local out_dir=$1
    local report=$2

    log_info "Analyse des Notes et brouillons..."

    {
        echo "--- Apple Notes (acces limite sans permissions) ---"
        local notes_db="${HOME}/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"
        if [[ -f "$notes_db" ]]; then
            echo "Base de donnees Notes trouvee: $notes_db"
            sqlite3 "$notes_db" "SELECT ZTITLE FROM ZNOTE WHERE ZTITLE LIKE '%proton%' LIMIT 10;" 2>/dev/null || echo "  Impossible de lire la base Notes (permissions)"
        else
            echo "Base de donnees Notes non trouvee"
        fi
        echo ""

        echo "--- Documents recents (< 365 jours) contenant 'proton' ---"
        find "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads" \
            -type f -mtime -365 -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
            grep -il "proton" "$f" 2>/dev/null | head -30 | sed "s|^|  |"
        done
        echo ""

        echo "--- Documents recents avec mots-cles sensibles ---"
        local keywords="password|mot de passe|seed|private|secret|cle privee|backup|recovery"
        find "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads" \
            -type f -mtime -365 -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
            grep -ilE "$keywords" "$f" 2>/dev/null | head -20 | sed "s|^|  |"
        done
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 07 : MOTS DE PASSE NAVIGATEURS
# =============================================================================

scan_07_browser_passwords() {
    local out_dir=$1
    local report=$2

    log_info "Analyse des mots de passe des navigateurs..."

    {
        echo "--- Chrome Login Data (presence du fichier) ---"
        local chrome_login="${HOME}/Library/Application Support/Google/Chrome/Default/Login Data"
        if [[ -f "$chrome_login" ]]; then
            echo "Fichier trouve: $chrome_login"
            echo "Taille: $(stat -f%z "$chrome_login" 2>/dev/null || echo 'N/A') octets"
            echo "--- Entrees contenant 'proton' (urls) ---"
            sqlite3 "$chrome_login" "SELECT origin_url FROM logins WHERE origin_url LIKE '%proton%' LIMIT 20;" 2>/dev/null || echo "  Base verrouillee ou inaccessible"
        else
            echo "Chrome Login Data non trouve"
        fi
        echo ""

        echo "--- Brave Login Data (presence du fichier) ---"
        local brave_login="${HOME}/Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data"
        if [[ -f "$brave_login" ]]; then
            echo "Fichier trouve: $brave_login"
            echo "Taille: $(stat -f%z "$brave_login" 2>/dev/null || echo 'N/A') octets"
            echo "--- Entrees contenant 'proton' (urls) ---"
            sqlite3 "$brave_login" "SELECT origin_url FROM logins WHERE origin_url LIKE '%proton%' LIMIT 20;" 2>/dev/null || echo "  Base verrouillee ou inaccessible"
        else
            echo "Brave Login Data non trouve"
        fi
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 08 : LOCALSTORAGE / COOKIES
# =============================================================================

scan_08_localstorage_cookies() {
    local out_dir=$1
    local report=$2

    log_info "Analyse du LocalStorage et des Cookies..."

    {
        echo "--- Cookies Chrome (fichiers proton) ---"
        local chrome_cookies="${HOME}/Library/Application Support/Google/Chrome/Default/Cookies"
        if [[ -f "$chrome_cookies" ]]; then
            sqlite3 "$chrome_cookies" "SELECT host_key, name, value FROM cookies WHERE host_key LIKE '%proton%' LIMIT 20;" 2>/dev/null || echo "  Base verrouillee"
        else
            echo "Cookies Chrome non trouves"
        fi
        echo ""

        echo "--- Cookies Brave (fichiers proton) ---"
        local brave_cookies="${HOME}/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies"
        if [[ -f "$brave_cookies" ]]; then
            sqlite3 "$brave_cookies" "SELECT host_key, name, value FROM cookies WHERE host_key LIKE '%proton%' LIMIT 20;" 2>/dev/null || echo "  Base verrouillee"
        else
            echo "Cookies Brave non trouves"
        fi
        echo ""

        echo "--- Fichiers leveldb (proton) ---"
        find "${HOME}/Library/Application Support" -path "*leveldb*" -name "*proton*" 2>/dev/null | head -20 || echo "Aucun fichier leveldb proton trouve"
        echo ""

        echo "--- IndexedDB (proton) ---"
        find "${HOME}/Library/Application Support" -path "*IndexedDB*" -iname "*proton*" 2>/dev/null | head -20 || echo "Aucun IndexedDB proton trouve"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 09 : PATTERNS SENSIBLES
# =============================================================================

scan_09_sensitive_patterns() {
    local out_dir=$1
    local report=$2

    log_info "Recherche de patterns sensibles..."

    {
        echo "--- Patterns: password=, api_key, token, secret ---"
        grep -ri -a -E "password=|api_key|apikey|token=|secret=|private_key|sk-[a-zA-Z0-9]+|pk-[a-zA-Z0-9]+" \
            "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads" \
            2>/dev/null | head -50 || echo "Aucun pattern sensible trouve"
        echo ""

        echo "--- Recherche de cles privées (BEGIN PRIVATE KEY) ---"
        grep -ri -a -l "BEGIN.*PRIVATE KEY" \
            "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads" \
            2>/dev/null | head -20 || echo "Aucune cle privee trouvee"
        echo ""

        echo "--- Recherche de tokens d'API (pattern large) ---"
        grep -ri -a -E "[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}" \
            "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads" \
            2>/dev/null | head -30 || echo "Aucun token detecte"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 10 : HISTORIQUE NAVIGATEURS
# =============================================================================

scan_10_browser_history() {
    local out_dir=$1
    local report=$2

    log_info "Analyse de l'historique des navigateurs..."

    {
        echo "--- Chrome History (URLs proton) ---"
        local chrome_hist="${HOME}/Library/Application Support/Google/Chrome/Default/History"
        if [[ -f "$chrome_hist" ]]; then
            sqlite3 "$chrome_hist" "SELECT url, title, datetime(last_visit_time/1000000-11644473600, 'unixepoch') as last_visit FROM urls WHERE url LIKE '%proton%' ORDER BY last_visit_time DESC LIMIT 30;" 2>/dev/null || echo "  Base verrouillee"
        else
            echo "Chrome History non trouvee"
        fi
        echo ""

        echo "--- Chrome Downloads (fichiers proton) ---"
        if [[ -f "$chrome_hist" ]]; then
            sqlite3 "$chrome_hist" "SELECT target_path, datetime(start_time/1000000-11644473600, 'unixepoch') FROM downloads WHERE target_path LIKE '%proton%' LIMIT 20;" 2>/dev/null || echo "  Base verrouillee"
        fi
        echo ""

        echo "--- Brave History (URLs proton) ---"
        local brave_hist="${HOME}/Library/Application Support/BraveSoftware/Brave-Browser/Default/History"
        if [[ -f "$brave_hist" ]]; then
            sqlite3 "$brave_hist" "SELECT url, title, datetime(last_visit_time/1000000-11644473600, 'unixepoch') as last_visit FROM urls WHERE url LIKE '%proton%' ORDER BY last_visit_time DESC LIMIT 30;" 2>/dev/null || echo "  Base verrouillee"
        else
            echo "Brave History non trouvee"
        fi
        echo ""

        echo "--- Safari History ---"
        local safari_hist="${HOME}/Library/Safari/History.db"
        if [[ -f "$safari_hist" ]]; then
            sqlite3 "$safari_hist" "SELECT history_items.url, history_visits.visit_time FROM history_items JOIN history_visits ON history_items.id = history_visits.history_item WHERE history_items.url LIKE '%proton%' ORDER BY history_visits.visit_time DESC LIMIT 30;" 2>/dev/null || echo "  Base verrouillee ou inaccessible"
        else
            echo "Safari History non trouvee"
        fi
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 11 : CACHE COMPLET
# =============================================================================

scan_11_cache() {
    local out_dir=$1
    local report=$2

    log_info "Analyse du cache complet..."

    {
        echo "--- IndexedDB (chemins proton.me) ---"
        find "${HOME}/Library/Application Support/Google/Chrome" -path "*IndexedDB*proton*" 2>/dev/null | head -20 || echo "Aucun IndexedDB proton (Chrome)"
        find "${HOME}/Library/Application Support/BraveSoftware" -path "*IndexedDB*proton*" 2>/dev/null | head -20 || echo "Aucun IndexedDB proton (Brave)"
        echo ""

        echo "--- Cache Code (proton.me) ---"
        find "${HOME}/Library/Caches" -path "*proton*" 2>/dev/null | head -20 || echo "Aucun cache proton"
        echo ""

        echo "--- leveldb ---"
        find "${HOME}/Library/Application Support" -name "*.ldb" -path "*proton*" 2>/dev/null | head -20 || echo "Aucun fichier leveldb proton"
        echo ""

        echo "--- Cache GPU (proton) ---"
        find "${HOME}/Library/Application Support" -path "*GPUCache*" -path "*proton*" 2>/dev/null | head -10 || echo "Aucun GPUCache proton"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 12 : FICHIERS TEMPORAIRES
# =============================================================================

scan_12_temp_files() {
    local out_dir=$1
    local report=$2

    log_info "Analyse des fichiers temporaires..."

    {
        echo "--- /tmp (fichiers proton) ---"
        find /tmp -iname "*proton*" -type f 2>/dev/null | head -20 || echo "Aucun fichier temporaire proton dans /tmp"
        echo ""

        echo "--- ~/Library/Caches (fichiers proton) ---"
        find "${HOME}/Library/Caches" -iname "*proton*" 2>/dev/null | head -20 || echo "Aucun cache proton"
        echo ""

        echo "--- ~/Library/Containers (apps proton) ---"
        find "${HOME}/Library/Containers" -iname "*proton*" 2>/dev/null | head -20 || echo "Aucun conteneur proton"
        echo ""

        echo "--- Fichiers temporaires recents (< 7 jours) ---"
        find /tmp -type f -mtime -7 2>/dev/null | head -30 || echo ""
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 13 : CORBEILLE
# =============================================================================

scan_13_trash() {
    local out_dir=$1
    local report=$2

    log_info "Analyse de la corbeille..."

    {
        echo "--- Contenu de ~/.Trash ---"
        find "${HOME}/.Trash" -type f 2>/dev/null | head -50 || echo "Corbeille vide ou inaccessible"
        echo ""

        echo "--- Fichiers Proton dans la corbeille ---"
        find "${HOME}/.Trash" -iname "*proton*" 2>/dev/null | head -20 || echo "Aucun fichier Proton dans la corbeille"
        echo ""

        echo "--- Fichiers .asc/.gpg dans la corbeille ---"
        find "${HOME}/.Trash" \( -name "*.asc" -o -name "*.gpg" -o -name "*.pgp" \) 2>/dev/null | head -20 || echo "Aucun fichier PGP dans la corbeille"
        echo ""

        echo "--- Fichiers 'seed' dans la corbeille ---"
        find "${HOME}/.Trash" -iname "*seed*" 2>/dev/null | head -20 || echo "Aucun fichier 'seed' dans la corbeille"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 14 : TIME MACHINE
# =============================================================================

scan_14_time_machine() {
    local out_dir=$1
    local report=$2

    log_info "Analyse de Time Machine..."

    {
        echo "--- Snapshots locaux ---"
        tmutil listlocalsnapshots / 2>/dev/null | head -20 || echo "Aucun snapshot local ou Time Machine desactive"
        echo ""

        echo "--- Dernier backup ---"
        tmutil latestbackup 2>/dev/null || echo "Aucun backup disponible"
        echo ""

        echo "--- Volumes de backup montes ---"
        tmutil destinationinfo 2>/dev/null || echo "Aucune destination Time Machine configuree"
        echo ""

        echo "--- Liste des backups ---"
        tmutil listbackups 2>/dev/null | head -10 || echo ""
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 15 : RECHERCHE BRUTE PROTON
# =============================================================================

scan_15_brute_search() {
    local out_dir=$1
    local report=$2

    log_info "Recherche brute 'proton' dans les documents..."

    {
        echo "--- Grep recursif dans Documents, Desktop, Downloads ---"
        echo "  (limite: 100 resultats max, fichiers < 1Mo)"
        echo ""

        local count=0
        for dir in "${HOME}/Documents" "${HOME}/Desktop" "${HOME}/Downloads"; do
            if [[ -d "$dir" ]]; then
                echo "=== $dir ==="
                find "$dir" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                    if [[ $count -ge 100 ]]; then
                        break
                    fi
                    local results
                    results=$(grep -i -a -E "proton" "$f" 2>/dev/null | head -3)
                    if [[ -n "$results" ]]; then
                        echo "  FICHIER: $f"
                        echo "$results" | sed 's/^/    /'
                        echo ""
                        count=$((count + 1))
                    fi
                done
            fi
        done

        if [[ $count -ge 100 ]]; then
            echo "  [LIMITE ATTEINTE: 100 resultats]"
        fi
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 16 : MAIL.APP
# =============================================================================

scan_16_mail_app() {
    local out_dir=$1
    local report=$2

    log_info "Analyse de Mail.app..."

    {
        echo "--- Comptes Mail configurés ---"
        defaults read com.apple.mail MailAccounts 2>/dev/null | grep -E "(AccountName|EmailAddress|AccountType)" | head -30 || echo "Aucun compte Mail configure ou inaccessible"
        echo ""

        echo "--- Fichiers .emlx (proton) ---"
        find "${HOME}/Library/Mail" -iname "*.emlx" -path "*proton*" 2>/dev/null | head -20 || echo "Aucun .emlx proton trouve"
        echo ""

        echo "--- Boites aux lettres (.mbox) ---"
        find "${HOME}/Library/Mail" -name "*.mbox" -type d 2>/dev/null | head -20 || echo "Aucune .mbox trouvee"
        echo ""

        echo "--- Recherche 'proton' dans les messages recents ---"
        find "${HOME}/Library/Mail" -name "*.emlx" -type f -mtime -90 2>/dev/null | while read -r f; do
            grep -il "proton" "$f" 2>/dev/null | head -20
        done
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 17 : APPS NOTES TIERCES
# =============================================================================

scan_17_third_party_notes() {
    local out_dir=$1
    local report=$2

    log_info "Analyse des applications de notes tierces..."

    {
        echo "--- Bear ---"
        local bear_dir="${HOME}/Library/Containers/net.shinyfrog.bear"
        if [[ -d "$bear_dir" ]]; then
            echo "Bear detecte: $bear_dir"
            find "$bear_dir" -type f -name "*.bearnote" 2>/dev/null | head -10 || echo "  Aucune note Bear"
            find "$bear_dir" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                strings "$f" 2>/dev/null | grep -i "proton" | head -5 | sed "s|^|    |"
            done
        else
            echo "Bear non installe"
        fi
        echo ""

        echo "--- Notion ---"
        local notion_dir="${HOME}/Library/Application Support/Notion"
        if [[ -d "$notion_dir" ]]; then
            echo "Notion detecte: $notion_dir"
            find "$notion_dir" -type f -name "*.json" -o -name "*.sqlite" 2>/dev/null | head -10 || echo "  Aucune base Notion"
        else
            echo "Notion non installe"
        fi
        echo ""

        echo "--- Evernote ---"
        local evernote_dir="${HOME}/Library/Application Support/Evernote"
        if [[ -d "$evernote_dir" ]]; then
            echo "Evernote detecte: $evernote_dir"
            find "$evernote_dir" -type f \( -name "*.enex" -o -name "*.html" \) 2>/dev/null | head -10 || echo "  Aucune note Evernote"
        else
            echo "Evernote non installe"
        fi
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 18 : CLIPBOARD MANAGERS
# =============================================================================

scan_18_clipboard_managers() {
    local out_dir=$1
    local report=$2

    log_info "Analyse des gestionnaires de presse-papiers..."

    {
        echo "--- PasteBot ---"
        local pastebot_dir="${HOME}/Library/Application Support/PasteBot"
        if [[ -d "$pastebot_dir" ]]; then
            echo "PasteBot detecte"
            find "$pastebot_dir" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                strings "$f" 2>/dev/null | grep -i "proton" | head -10 | sed "s|^|    |"
            done
        else
            echo "PasteBot non detecte"
        fi
        echo ""

        echo "--- Paste ---"
        local paste_dir="${HOME}/Library/Application Support/Paste"
        if [[ -d "$paste_dir" ]]; then
            echo "Paste detecte"
            find "$paste_dir" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                strings "$f" 2>/dev/null | grep -i "proton" | head -10 | sed "s|^|    |"
            done
        else
            echo "Paste non detecte"
        fi
        echo ""

        echo "--- Flycut ---"
        local flycut_dir="${HOME}/Library/Application Support/Flycut"
        if [[ -d "$flycut_dir" ]]; then
            echo "Flycut detecte"
            find "$flycut_dir" -type f -size -${MAX_GREP_SIZE}c 2>/dev/null | while read -r f; do
                strings "$f" 2>/dev/null | grep -i "proton" | head -10 | sed "s|^|    |"
            done
        else
            echo "Flycut non detecte"
        fi
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 19 : LOGS SYSTEME
# =============================================================================

scan_19_system_logs() {
    local out_dir=$1
    local report=$2

    log_info "Analyse des logs systeme..."

    {
        echo "--- Logs recents (proton) ---"
        log show --predicate 'eventMessage contains "proton"' --last 1h 2>/dev/null | head -30 || echo "Aucun log recent contenant 'proton'"
        echo ""

        echo "--- system.log (grep proton) ---"
        if [[ -f "/var/log/system.log" ]]; then
            grep -i "proton" /var/log/system.log 2>/dev/null | tail -30 || echo "Aucune entree 'proton' dans system.log"
        else
            echo "system.log non accessible"
        fi
        echo ""

        echo "--- Logs utilisateur (proton) ---"
        log show --predicate 'subsystem contains "proton"' --last 24h 2>/dev/null | head -30 || echo "Aucun log de subsystem 'proton'"
        echo ""

        echo "--- Crash Reports (proton) ---"
        find "${HOME}/Library/Logs/DiagnosticReports" -iname "*proton*" 2>/dev/null | head -20 || echo "Aucun crash report proton"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# ZONE 20 : COPIE FICHIERS SENSIBLES
# =============================================================================

scan_20_copy_sensitive() {
    local out_dir=$1
    local report=$2

    log_info "Copie des fichiers sensibles..."

    local extracted_dir="${out_dir}/extracted"
    mkdir -p "$extracted_dir"

    {
        echo "--- Copie des fichiers .asc (< ${MAX_COPY_SIZE} octets) ---"
        find /Users -name "*.asc" -type f -size -${MAX_COPY_SIZE}c 2>/dev/null | head -20 | while read -r f; do
            local basename_f
            basename_f=$(basename "$f")
            cp "$f" "${extracted_dir}/${basename_f}" 2>/dev/null && echo "  COPIE: $f" || echo "  ERREUR: $f"
        done
        echo ""

        echo "--- Copie des fichiers .gpg (< ${MAX_COPY_SIZE} octets) ---"
        find /Users -name "*.gpg" -type f -size -${MAX_COPY_SIZE}c 2>/dev/null | head -20 | while read -r f; do
            local basename_f
            basename_f=$(basename "$f")
            cp "$f" "${extracted_dir}/${basename_f}" 2>/dev/null && echo "  COPIE: $f" || echo "  ERREUR: $f"
        done
        echo ""

        echo "--- Copie des fichiers .pgp (< ${MAX_COPY_SIZE} octets) ---"
        find /Users -name "*.pgp" -type f -size -${MAX_COPY_SIZE}c 2>/dev/null | head -20 | while read -r f; do
            local basename_f
            basename_f=$(basename "$f")
            cp "$f" "${extracted_dir}/${basename_f}" 2>/dev/null && echo "  COPIE: $f" || echo "  ERREUR: $f"
        done
        echo ""

        echo "--- Copie des fichiers .pem (< ${MAX_COPY_SIZE} octets) ---"
        find /Users -name "*.pem" -type f -size -${MAX_COPY_SIZE}c 2>/dev/null | head -20 | while read -r f; do
            local basename_f
            basename_f=$(basename "$f")
            cp "$f" "${extracted_dir}/${basename_f}" 2>/dev/null && echo "  COPIE: $f" || echo "  ERREUR: $f"
        done
        echo ""

        echo "--- Copie des fichiers 'seed' (< ${MAX_COPY_SIZE} octets) ---"
        find /Users -iname "*seed*" -type f -size -${MAX_COPY_SIZE}c 2>/dev/null | head -20 | while read -r f; do
            local basename_f
            basename_f=$(basename "$f")
            cp "$f" "${extracted_dir}/${basename_f}" 2>/dev/null && echo "  COPIE: $f" || echo "  ERREUR: $f"
        done
        echo ""

        echo "--- Fichiers extraits ---"
        ls -la "$extracted_dir" 2>/dev/null || echo "Aucun fichier extrait"
        echo ""
    } >> "$report"

    return 0
}

# =============================================================================
# FINALISATION DU RAPPORT
# =============================================================================

finalize_report() {
    local report=$1
    local out_dir=$2

    log_info "Finalisation du rapport..."

    # Compteurs
    local completed=0
    local errors=0
    for status in "${SCAN_STATUS[@]}"; do
        if [[ "$status" == "COMPLETED" ]]; then
            completed=$((completed + 1))
        else
            errors=$((errors + 1))
        fi
    done

    # Footer
    cat >> "$report" << EOF

================================================================================
                           RESUME DU SCAN
================================================================================

Zones scannees     : 20
Terminees (OK)     : ${completed}
Erreurs            : ${errors}
Dossier de sortie  : ${out_dir}
Fichier rapport    : ${report}
Case ID            : ${CASE_ID}

Statuts par zone:
EOF

    local i
    for i in {1..20}; do
        local padded_num
        padded_num=$(printf "%02d" "$i")
        local status="${SCAN_STATUS[$i]:-SKIPPED}"
        local duration=0
        if [[ -n "${SCAN_START_TIMES[$i]:-}" && -n "${SCAN_END_TIMES[$i]:-}" ]]; then
            duration=$((SCAN_END_TIMES[i] - SCAN_START_TIMES[i]))
        fi
        printf "  [${padded_num}/20] %-40s %s (%ds)\n" "${SCAN_NAMES[$i]}" "$status" "$duration" >> "$report"
    done

    cat >> "$report" << 'EOF'

================================================================================
                         FIN DU RAPPORT
================================================================================

Ce rapport est confidentiel - Proton AG 2026 - Reference CCG
Distribution non autorisee strictement interdite.

Les donnees collectees sont a usage exclusif des professionnels habilites
sous accord du Centre de Cybercriminalite de la Gendarmerie (CCG).

Proton AG
Route de la Galaise 32
1228 Plan-les-Ouates
Suisse

support@proton.ch
================================================================================
EOF

    # Mettre a jour case_summary.json
    local hostname
    local user
    hostname=$(hostname 2>/dev/null || echo "inconnu")
    user=$(whoami 2>/dev/null || echo "inconnu")

    local scans_json=""
    for i in {1..20}; do
        [[ -n "$scans_json" ]] && scans_json="${scans_json},"
        local status="${SCAN_STATUS[$i]:-SKIPPED}"
        local start_t="${SCAN_START_TIMES[$i]:-0}"
        local end_t="${SCAN_END_TIMES[$i]:-0}"
        local dur=0
        [[ "$start_t" != "0" && "$end_t" != "0" ]] && dur=$((end_t - start_t))
        scans_json="${scans_json}{\"zone\":$i,\"status\":\"$status\",\"duration\":$dur}"
    done

    cat > "$CASE_JSON" << EOF
{
  "tool": "proton-scan.sh",
  "version": "${SCRIPT_VERSION}",
  "timestamp": "${REPORT_DATE}",
  "hostname": "${hostname}",
  "user": "${user}",
  "case_id": "${CASE_ID}",
  "output_dir": "${out_dir}",
  "encrypted": ${ENCRYPT_ZIP},
  "summary": {
    "total_zones": 20,
    "completed": ${completed},
    "errors": ${errors}
  },
  "scans": [${scans_json}]
}
EOF

    log_success "Rapport finalise: $report"
}

# =============================================================================
# CREATION DU ZIP
# =============================================================================

create_zip() {
    local out_dir=$1

    if $ENCRYPT_ZIP; then
        log_info "Creation du ZIP chiffre..."
        local zip_file="${out_dir}.zip"
        local zip_password="PROTON-CCG-${CASE_ID}-${TIMESTAMP}"

        # Utiliser zip avec mot de passe
        if command -v zip &>/dev/null; then
            (cd "$(dirname "$out_dir")" && zip -r -q -e -P "$zip_password" "$(basename "$zip_file")" "$(basename "$out_dir")" 2>/dev/null) && \
                log_success "ZIP chiffre cree: $zip_file" || \
                log_warn "Echec de la creation du ZIP chiffre"
            log_info "Mot de passe du ZIP: $zip_password"
        else
            log_warn "Commande 'zip' non disponible, archive non creee"
        fi
    fi
}

# =============================================================================
# NOMS DES ZONES
# =============================================================================

declare -a SCAN_NAMES
SCAN_NAMES[1]="Infos systeme"
SCAN_NAMES[2]="Keychain"
SCAN_NAMES[3]="Fichiers PGP/Proton"
SCAN_NAMES[4]="Seed phrases BIP39"
SCAN_NAMES[5]="Apps Proton locales"
SCAN_NAMES[6]="Notes et brouillons"
SCAN_NAMES[7]="Mots de passe navigateurs"
SCAN_NAMES[8]="LocalStorage / Cookies"
SCAN_NAMES[9]="Patterns sensibles"
SCAN_NAMES[10]="Historique navigateurs"
SCAN_NAMES[11]="Cache complet"
SCAN_NAMES[12]="Fichiers temporaires"
SCAN_NAMES[13]="Corbeille"
SCAN_NAMES[14]="Time Machine"
SCAN_NAMES[15]="Recherche brute proton"
SCAN_NAMES[16]="Mail.app"
SCAN_NAMES[17]="Apps notes tierces"
SCAN_NAMES[18]="Clipboard managers"
SCAN_NAMES[19]="Logs systeme"
SCAN_NAMES[20]="Copie fichiers sensibles"

# =============================================================================
# FONCTION PRINCIPALE
# =============================================================================

main() {
    # Parsing des arguments
    parse_arguments "$@"

    # Verifier le lockfile
    check_lockfile

    # Afficher la banniere
    show_banner

    # Authentification
    authenticate_user

    # Initialiser le repertoire de sortie
    init_output_dir

    # Initialiser le rapport
    init_report

    log_info "Demarrage du diagnostic Proton"
    log_info "Case ID: $CASE_ID"
    log_info "Repertoire de sortie: $OUTPUT_DIR"
    echo ""

    local main_start
    main_start=$(date +%s)

    # Executer les 20 scans
    run_scan 1  "${SCAN_NAMES[1]}"  scan_01_system_info
    run_scan 2  "${SCAN_NAMES[2]}"  scan_02_keychain
    run_scan 3  "${SCAN_NAMES[3]}"  scan_03_pgp_files
    run_scan 4  "${SCAN_NAMES[4]}"  scan_04_seed_phrases
    run_scan 5  "${SCAN_NAMES[5]}"  scan_05_proton_apps
    run_scan 6  "${SCAN_NAMES[6]}"  scan_06_notes_drafts
    run_scan 7  "${SCAN_NAMES[7]}"  scan_07_browser_passwords
    run_scan 8  "${SCAN_NAMES[8]}"  scan_08_localstorage_cookies
    run_scan 9  "${SCAN_NAMES[9]}"  scan_09_sensitive_patterns
    run_scan 10 "${SCAN_NAMES[10]}" scan_10_browser_history
    run_scan 11 "${SCAN_NAMES[11]}" scan_11_cache
    run_scan 12 "${SCAN_NAMES[12]}" scan_12_temp_files
    run_scan 13 "${SCAN_NAMES[13]}" scan_13_trash
    run_scan 14 "${SCAN_NAMES[14]}" scan_14_time_machine
    run_scan 15 "${SCAN_NAMES[15]}" scan_15_brute_search
    run_scan 16 "${SCAN_NAMES[16]}" scan_16_mail_app
    run_scan 17 "${SCAN_NAMES[17]}" scan_17_third_party_notes
    run_scan 18 "${SCAN_NAMES[18]}" scan_18_clipboard_managers
    run_scan 19 "${SCAN_NAMES[19]}" scan_19_system_logs
    run_scan 20 "${SCAN_NAMES[20]}" scan_20_copy_sensitive

    local main_end
    main_end=$(date +%s)
    local total_duration=$((main_end - main_start))

    # Finaliser le rapport
    finalize_report "$REPORT_FILE" "$OUTPUT_DIR"

    # Creer le ZIP si demande
    create_zip "$OUTPUT_DIR"

    # Afficher le resume
    echo ""
    print_magenta "======================================================================="
    print_magenta "                         SCAN TERMINE                                   "
    print_magenta "======================================================================="
    echo ""
    print_cyan   "  Duree totale     : ${total_duration}s"
    print_cyan   "  Rapport         : $REPORT_FILE"
    print_cyan   "  Resume JSON     : $CASE_JSON"
    print_cyan   "  Dossier         : $OUTPUT_DIR"
    echo ""

    if $ENCRYPT_ZIP; then
        print_cyan "  ZIP chiffre     : ${OUTPUT_DIR}.zip"
        print_yellow "  Mot de passe ZIP: PROTON-CCG-${CASE_ID}-${TIMESTAMP}"
    fi

    echo ""
    print_green  "  Diagnostic Proton termine avec succes."
    echo ""
    print_dim    "  Ce rapport est confidentiel - Proton AG 2026 - Reference CCG"
    echo ""
}

# =============================================================================
# POINT D'ENTREE
# =============================================================================

main "$@"
