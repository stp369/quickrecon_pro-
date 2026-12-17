#!/usr/bin/env bash
# =====================================================================
# quickrecon_pro.sh - Recon with selectable ffuf + gobuster modules
#
# Use ONLY on machines you own or have written permission to test.
#
# Usage:  ./quickrecon_pro.sh [options] [IP]
#   -m LIST   modules (comma list of ids, numbers, 'all' or 'default')
#   -d DOM    domain/hostname for vhost / subdomain / dns modules
#   -a        auto mode: no menus, best wordlists, default modules
#   -f        fast mode: skips the slow all-65535-port sweep, drops
#             --version-all, raises threads/parallel jobs, shortens
#             timeouts+retries. Combine with -a for a fully hands-off fast run.
#             Any env var you set yourself (THREADS=, FULL_SCAN=1, etc.) wins.
#   -h        help
#
# Env tuning (all optional):
#   THREADS=80  RATE=0 (req/s, 0=off)  TIMEOUT=8  RETRIES=2  MAXJOBS=4
#   MC=200,204,301,302,307,401,403   FC=   FS=   FW=   FL=
#   VHOST_THREADS=40 VHOST_TIMEOUT=10 (vhost/subdomain fuzzing, gentle like a manual ffuf run)
#   FULL_SCAN=0 (skip the all-ports sweep; default is ON so high ports are not missed)   FOLLOW=1 (follow redirects)   REC_DEPTH=2   EXT_LIST=php,txt (override)
#   DIR_WL= DNS_WL= PARAM_WL= BUCKET_WL=   (skip wordlist menus)
#   PARAM_PATH=/login.php   DNS_RESOLVER=ip:53
#
# New in pro v2: module "dns_brute" - real A-record DNS brute-force via dig
# (parallel, THREADS-wide). Picks a DNS wordlist automatically the same way
# the other DNS/vhost modules do (menu in interactive mode, first existing
# path under -a/AUTO=1 or non-tty, or DNS_WL=/path to skip the menu).
# Every resolved host.domain -> ip is added to /etc/hosts automatically when
# run as root, else printed as a ready sudo command to paste.
# =====================================================================

set -o pipefail

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLU=$'\e[34m'; BLD=$'\e[1m'; RST=$'\e[0m'
info() { echo "${BLU}[*]${RST} $*"; }
ok()   { echo "${GRN}[+]${RST} $*"; }
warn() { echo "${YLW}[!]${RST} $*"; }
err()  { echo "${RED}[-]${RST} $*" >&2; }

print_banner() {
    echo "${BLD}${BLU}"
    cat <<'BANNER'
 ███  █   █ ███ █████ █  █ ████  █████ █████  ███  █   █
█   █ █   █  █  █     █ █  █   █ █     █     █   █ ██  █
█   █ █   █  █  █     ██   ████  ████  █     █   █ █ █ █
█  █  █   █  █  █     █ █  █  █  █     █     █   █ █  ██
 ## █  ███  ███ █████ █  █ █   █ █████ █████  ███  █   █

████  ████   ███
█   █ █   █ █   █
████  ████  █   █
█     █  █  █   █
█     █   █  ███
BANNER
    echo "${RST}${YLW}                                               by stp369${RST}"
    echo
}
print_banner

# Remember which knobs the user set explicitly (before defaults below fill
# them in) so -f/FAST=1 only tunes the ones still at their stock default.
U_THREADS=${THREADS+1}; U_TIMEOUT=${TIMEOUT+1}; U_RETRIES=${RETRIES+1}
U_VHOST_THREADS=${VHOST_THREADS+1}; U_VHOST_TIMEOUT=${VHOST_TIMEOUT+1}
U_REC_DEPTH=${REC_DEPTH+1}; U_MAXJOBS=${MAXJOBS+1}; U_FULL_SCAN=${FULL_SCAN+1}

THREADS="${THREADS:-80}"
RATE="${RATE:-0}"
TIMEOUT="${TIMEOUT:-8}"
RETRIES="${RETRIES:-2}"
MAXJOBS="${MAXJOBS:-4}"
MC="${MC:-200,204,301,302,307,401,403}"
FC="${FC:-}"; FS="${FS:-}"; FW="${FW:-}"; FL="${FL:-}"
FOLLOW="${FOLLOW:-0}"
VHOST_THREADS="${VHOST_THREADS:-40}"
VHOST_TIMEOUT="${VHOST_TIMEOUT:-10}"
FULL_SCAN="${FULL_SCAN:-1}"
REC_DEPTH="${REC_DEPTH:-2}"
MAX_REC_DIRS="${MAX_REC_DIRS:-20}"
EXT_LIST="${EXT_LIST:-}"
AUTO="${AUTO:-0}"
FAST="${FAST:-0}"
MODULES="${MODULES:-}"
DOMAIN="${DOMAIN:-}"
DIR_WL="${DIR_WL:-}"; DNS_WL="${DNS_WL:-}"; PARAM_WL="${PARAM_WL:-}"; BUCKET_WL="${BUCKET_WL:-}"
PARAM_PATH="${PARAM_PATH:-}"
DNS_RESOLVER="${DNS_RESOLVER:-}"

usage() { awk 'NR==1{next} /^# =+$/{n++; if(n==2) exit} {print}' "$0" | sed 's/^# \{0,1\}//'; }

while getopts ":am:d:fh" o; do
    case $o in
        a) AUTO=1 ;;
        m) MODULES=$OPTARG ;;
        d) DOMAIN=$OPTARG ;;
        f) FAST=1 ;;
        h) usage; exit 0 ;;
        *) usage; exit 1 ;;
    esac
done
shift $((OPTIND-1))

NMAP_SPEED="-T4"
if [[ $FAST == 1 ]]; then
    [[ -z $U_THREADS ]]       && THREADS=150
    [[ -z $U_VHOST_THREADS ]] && VHOST_THREADS=80
    [[ -z $U_TIMEOUT ]]       && TIMEOUT=5
    [[ -z $U_VHOST_TIMEOUT ]] && VHOST_TIMEOUT=6
    [[ -z $U_RETRIES ]]       && RETRIES=1
    [[ -z $U_REC_DEPTH ]]     && REC_DEPTH=1
    [[ -z $U_MAXJOBS ]]       && MAXJOBS=8
    [[ -z $U_FULL_SCAN ]]     && FULL_SCAN=0
    NMAP_SPEED="-T5"
    info "Fast mode: FULL_SCAN=$FULL_SCAN, THREADS=$THREADS, TIMEOUT=${TIMEOUT}s, RETRIES=$RETRIES, MAXJOBS=$MAXJOBS, nmap $NMAP_SPEED"
fi

# =====================================================================
# Modules
# =====================================================================
MOD_IDS=(ffuf_dir ffuf_ext ffuf_vhost ffuf_sub ffuf_get ffuf_post ffuf_rec
         gb_dir gb_ext gb_dns gb_vhost gb_rec gb_s3 gb_gcs dns_brute)
MOD_LABEL=(
 "ffuf     Directory enumeration"
 "ffuf     File extension enumeration (auto-detected extensions)"
 "ffuf     VHost enumeration (Host header)"
 "ffuf     Subdomain enumeration (HTTP-based, needs name resolution)"
 "ffuf     GET parameter discovery"
 "ffuf     POST parameter discovery"
 "ffuf     Recursive directory enumeration"
 "gobuster Directory enumeration"
 "gobuster File extension enumeration (auto-detected extensions)"
 "gobuster DNS subdomain enumeration (real DNS)"
 "gobuster VHost enumeration"
 "gobuster Recursive directories (script loop)"
 "gobuster S3 bucket enumeration   (needs bucket wordlist, scope!)"
 "gobuster GCS bucket enumeration  (needs bucket wordlist, scope!)"
 "dig      Real DNS brute-force (A-record resolution, parallel, auto /etc/hosts)"
)
DEFAULT_MODS="ffuf_dir,ffuf_ext,ffuf_vhost,gb_dir"
ALL_MODS="ffuf_dir,ffuf_ext,ffuf_vhost,ffuf_sub,ffuf_get,ffuf_post,ffuf_rec,gb_dir,gb_ext,gb_dns,gb_vhost,gb_rec,dns_brute"
SEL=""

want()     { [[ ",$SEL," == *",$1,"* ]]; }
want_any() { local m; for m in "$@"; do want "$m" && return 0; done; return 1; }
add_mod()  { want "$1" || SEL+="${SEL:+,}$1"; }
valid_mod(){ local m; for m in "${MOD_IDS[@]}"; do [[ $m == "$1" ]] && return 0; done; return 1; }
drop_mods(){ local m; for m in "$@"; do SEL=$(tr ',' '\n' <<<"$SEL" | grep -vxF "$m" | paste -sd, -); done; }

select_modules() {
    local ans="" tok n
    if [[ -n $MODULES ]]; then
        ans=$MODULES
    elif [[ $AUTO == 1 || ! -t 0 ]]; then
        ans=default
    else
        echo
        echo "${BLD}Select modules:${RST}"
        for n in "${!MOD_IDS[@]}"; do
            printf "  %2d) %-11s %s\n" $((n+1)) "${MOD_IDS[$n]}" "${MOD_LABEL[$n]}"
        done
        echo "   all) everything except S3/GCS     Enter) default (ffuf dir+ext+vhost, gobuster dir)"
        read -rp "Choose (e.g. 1,2,8 or all): " ans
        ans="${ans:-default}"
    fi
    for tok in $(tr ',;' '  ' <<<"$ans"); do
        case $tok in
            all)     for n in ${ALL_MODS//,/ }; do add_mod "$n"; done ;;
            default) for n in ${DEFAULT_MODS//,/ }; do add_mod "$n"; done ;;
            ''|*[!0-9]*)
                if valid_mod "$tok"; then add_mod "$tok"; else warn "Unknown module: $tok"; fi ;;
            *)
                if (( tok >= 1 && tok <= ${#MOD_IDS[@]} )); then add_mod "${MOD_IDS[tok-1]}"
                else warn "Unknown module number: $tok"; fi ;;
        esac
    done
    [[ -z $SEL ]] && { err "No modules selected."; exit 1; }
}

# =====================================================================
# Wordlist menus
# =====================================================================
pick_wordlist() {   # pick_wordlist "Title" OUTVAR "path|label" ...
    local title=$1 outvar=$2; shift 2
    local -a paths=() labels=()
    local entry p l n choice
    for entry in "$@"; do
        p="${entry%%|*}"; l="${entry#*|}"
        [[ -f "$p" ]] || continue
        paths+=("$p"); labels+=("$l")
    done
    if [[ ${#paths[@]} -eq 0 ]]; then printf -v "$outvar" ''; return 1; fi
    if [[ $AUTO == 1 || ! -t 0 ]]; then printf -v "$outvar" '%s' "${paths[0]}"; return 0; fi
    echo
    echo "${BLD}${title}${RST}"
    for n in "${!paths[@]}"; do
        printf "  %2d) %-52s %8s lines\n" $((n+1)) "${labels[$n]}" "$(wc -l < "${paths[$n]}")"
    done
    echo "   c) custom path     s) skip"
    while :; do
        read -rp "Choose [1]: " choice
        choice="${choice:-1}"
        if [[ $choice =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#paths[@]} )); then
            printf -v "$outvar" '%s' "${paths[choice-1]}"; return 0
        elif [[ $choice == c ]]; then
            read -rp "Path: " p
            if [[ -f "$p" ]]; then printf -v "$outvar" '%s' "$p"; return 0; else warn "File not found."; fi
        elif [[ $choice == s ]]; then
            printf -v "$outvar" ''; return 0
        else
            warn "Invalid choice."
        fi
    done
}

SL=/usr/share/seclists/Discovery
choose_wordlists() {
    if want_any ffuf_dir ffuf_ext ffuf_rec gb_dir gb_ext gb_rec && [[ -z $DIR_WL ]]; then
        pick_wordlist "Directory wordlist:" DIR_WL \
            "$SL/Web-Content/common.txt|seclists common.txt (fast)" \
            "/usr/share/wordlists/dirb/common.txt|dirb common.txt (fast)" \
            "/usr/share/dirb/wordlists/common.txt|dirb common.txt (fast)" \
            "$SL/Web-Content/quickhits.txt|seclists quickhits.txt (files/paths)" \
            "$SL/Web-Content/raft-small-directories.txt|raft-small-directories" \
            "$SL/Web-Content/raft-medium-directories.txt|raft-medium-directories" \
            "$SL/Web-Content/raft-large-directories.txt|raft-large-directories (slow)" \
            "$SL/Web-Content/big.txt|seclists big.txt" \
            "/usr/share/wordlists/dirb/big.txt|dirb big.txt" \
            "$SL/Web-Content/directory-list-2.3-small.txt|directory-list-2.3-small" \
            "$SL/Web-Content/directory-list-2.3-medium.txt|directory-list-2.3-medium (slow)" \
            "/usr/share/dirbuster/wordlists/directory-list-2.3-medium.txt|dirbuster directory-list-2.3-medium (slow)" \
            "$SL/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt|DirBuster-2007 medium (slow)"
        [[ -z $DIR_WL ]] && { err "No directory wordlist. sudo apt install -y seclists dirb"; exit 1; }
        ok "Dir wordlist: $DIR_WL"
    fi
    if want_any ffuf_vhost ffuf_sub gb_dns gb_vhost dns_brute && [[ -z $DNS_WL ]]; then
        pick_wordlist "DNS / subdomain wordlist:" DNS_WL \
            "$SL/DNS/subdomains-top1million-20000.txt|top1million-20000 (recommended, ~15s with ffuf)" \
            "$SL/DNS/subdomains-top1million-5000.txt|top1million-5000 (fast, may miss names like zabbix)" \
            "$SL/DNS/deepmagic.com-prefixes-top500.txt|deepmagic prefixes top500 (very fast)" \
            "$SL/DNS/namelist.txt|namelist.txt" \
            "$SL/DNS/bitquark-subdomains-top100000.txt|bitquark top100000" \
            "$SL/DNS/subdomains-top1million-110000.txt|top1million-110000 (slow)" \
            "$SL/DNS/dns-Jhaddix.txt|dns-Jhaddix.txt (very slow)"
        [[ -z $DNS_WL ]] && { warn "No DNS wordlist - dns/vhost/subdomain modules skipped."; drop_mods ffuf_vhost ffuf_sub gb_dns gb_vhost dns_brute; }
        [[ -n $DNS_WL ]] && ok "DNS wordlist: $DNS_WL"
    fi
    if want_any ffuf_get ffuf_post && [[ -z $PARAM_WL ]]; then
        pick_wordlist "Parameter-name wordlist:" PARAM_WL \
            "$SL/Web-Content/burp-parameter-names.txt|burp-parameter-names (best)" \
            "$SL/Web-Content/raft-small-words.txt|raft-small-words" \
            "$SL/Web-Content/raft-medium-words.txt|raft-medium-words" \
            "$SL/Web-Content/api/objects.txt|api objects.txt"
        [[ -z $PARAM_WL ]] && { warn "No parameter wordlist - param modules skipped."; drop_mods ffuf_get ffuf_post; }
        [[ -n $PARAM_WL ]] && ok "Param wordlist: $PARAM_WL"
    fi
    if want_any gb_s3 gb_gcs && [[ -z $BUCKET_WL ]]; then
        pick_wordlist "Bucket-name wordlist (S3/GCS):" BUCKET_WL \
            "$SL/DNS/subdomains-top1million-5000.txt|top1million-5000 (as bucket names)" \
            "$SL/DNS/namelist.txt|namelist.txt" \
            "$SL/Web-Content/common.txt|common.txt"
        [[ -z $BUCKET_WL ]] && { warn "No bucket wordlist - S3/GCS skipped."; drop_mods gb_s3 gb_gcs; }
        [[ -n $BUCKET_WL ]] && ok "Bucket wordlist: $BUCKET_WL"
    fi
}

# =====================================================================
# 1. Target + modules
# =====================================================================
TARGET="${1:-}"
[[ -z "$TARGET" ]] && read -rp "Target IP address: " TARGET

valid_ip() {
    local ip=$1 o
    [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
}
valid_ip "$TARGET" || { err "Invalid IPv4 address: $TARGET"; exit 1; }

select_modules

# ---------- tools ----------
NEED=(nmap curl python3)
want_any ffuf_dir ffuf_ext ffuf_vhost ffuf_sub ffuf_get ffuf_post ffuf_rec && NEED+=(ffuf)
want_any gb_dir gb_ext gb_dns gb_vhost gb_rec gb_s3 gb_gcs && NEED+=(gobuster)
want_any dns_brute && NEED+=(dig)
for t in "${NEED[@]}"; do
    command -v "$t" >/dev/null 2>&1 || { err "$t not found. Install it first."; exit 1; }
done
if want_any gb_s3 gb_gcs; then
    warn "S3/GCS modules query PUBLIC cloud buckets - only use names that are in your authorized scope."
fi

choose_wordlists
if want_any ffuf_get ffuf_post && [[ -z $PARAM_PATH && $AUTO != 1 && -t 0 ]]; then
    read -rp "Page for parameter fuzzing (e.g. /login.php, blank = auto-detect): " PARAM_PATH
fi
ok "Modules: $SEL"

# =====================================================================
# 2. Work dir + helpers
# =====================================================================
OUT="$(mktemp -d /tmp/quickrecon.XXXXXX)"
mkdir -p "$OUT"/{nmap,live}
LIVE="$OUT/live"
KEEP=0
cleanup() { tput cnorm 2>/dev/null; [[ $KEEP == 1 ]] || rm -rf "$OUT"; }
on_int() {
    local p
    for p in $(jobs -pr); do pkill -TERM -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done
    printf '\n'; exit 130
}
trap cleanup EXIT
trap on_int INT TERM

if [[ $EUID -eq 0 ]]; then SCAN_TYPE="-sS"; else SCAN_TYPE="-sT"; fi

# ---------- job queue + live output + spinner ----------
QUEUE=()
queue() { QUEUE+=("$(printf '%q ' "$@")"); }

declare -A LSEEN
strip_ansi() { sed -E 's/\x1b\[[0-9;?]*[A-Za-z]//g; s/\r/\n/g'; }

show_live() {
    local f tag total n chunk line
    for f in "$LIVE"/*.log; do
        [[ -e $f ]] || continue
        total=$(wc -l < "$f" 2>/dev/null); total=${total:-0}
        n=${LSEEN[$f]:-0}
        (( total > n )) || continue
        chunk=$(sed -n "$((n+1)),${total}p" "$f" | strip_ansi | grep -E 'Status:|Found:|\[Size|Discovered open port')
        LSEEN[$f]=$total
        tag=$(basename "$f" .log); tag=${tag%%_http*}
        while IFS= read -r line; do
            [[ -z $line ]] && continue
            printf '\r\033[K%s[+]%s %s%-10s%s %s\n' "$GRN" "$RST" "$BLU" "$tag" "$RST" "$line"
        done <<<"$chunk"
    done
}

run_queue() {   # run_queue "message"
    local msg=$1 total=${#QUEUE[@]} next=0 i=0 running frames='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
    (( total == 0 )) && return 0
    tput civis 2>/dev/null
    while :; do
        running=$(jobs -pr | wc -l)
        while (( next < total && running < MAXJOBS )); do
            eval "${QUEUE[$next]}" &
            next=$((next+1)); running=$((running+1))
        done
        (( next >= total && running == 0 )) && break
        show_live
        printf '\r%s%s%s %s [%d/%d done] ' "$BLU" "${frames:i++%${#frames}:1}" "$RST" "$msg" "$((next-running))" "$total"
        sleep 0.15
    done
    wait 2>/dev/null
    show_live
    printf '\r\033[K'
    tput cnorm 2>/dev/null
    QUEUE=()
}

run_simple() {  # run_simple "message" cmd...   (single job with spinner)
    local msg=$1; shift
    queue "$@"
    local old=$MAXJOBS; MAXJOBS=1
    run_queue "$msg"
    MAXJOBS=$old
}

# ---------- ffuf / gobuster argument builders ----------
FFUF_COMMON=()
build_ffuf_common() {
    FFUF_COMMON=(-t "$THREADS" -timeout "$TIMEOUT" -ac)
    ffuf -h 2>&1 | grep -q -- '-noninteractive' && FFUF_COMMON+=(-noninteractive)
    [[ -n $MC ]] && FFUF_COMMON+=(-mc "$MC")
    [[ -n $FC ]] && FFUF_COMMON+=(-fc "$FC")
    [[ -n $FS ]] && FFUF_COMMON+=(-fs "$FS")
    [[ -n $FW ]] && FFUF_COMMON+=(-fw "$FW")
    [[ -n $FL ]] && FFUF_COMMON+=(-fl "$FL")
    (( RATE > 0 )) && FFUF_COMMON+=(-rate "$RATE")
    (( FOLLOW )) && FFUF_COMMON+=(-r)
}

VFFUF_COMMON=()
build_vffuf_common() {
    VFFUF_COMMON=(-t "$VHOST_THREADS" -timeout "$VHOST_TIMEOUT" -ac)
    ffuf -h 2>&1 | grep -q -- '-noninteractive' && VFFUF_COMMON+=(-noninteractive)
    [[ -n $FC ]] && VFFUF_COMMON+=(-fc "$FC")
    [[ -n $FS ]] && VFFUF_COMMON+=(-fs "$FS")
    [[ -n $FW ]] && VFFUF_COMMON+=(-fw "$FW")
    [[ -n $FL ]] && VFFUF_COMMON+=(-fl "$FL")
    (( RATE > 0 )) && VFFUF_COMMON+=(-rate "$RATE")
}

declare -A GBH
load_gb_help() {
    local m
    for m in dir dns vhost s3 gcs; do GBH[$m]=$(gobuster "$m" -h 2>&1); done
}
gb_has() { grep -q -e "$2" <<<"${GBH[$1]}"; }

GBA=()
gb_args() {   # gb_args MODE -> fills GBA
    local m=$1
    GBA=(-t "$THREADS" -q)
    gb_has "$m" '--no-progress'      && GBA+=(--no-progress)
    gb_has "$m" '--no-error'         && GBA+=(--no-error)
    gb_has "$m" '--no-color'         && GBA+=(--no-color)
    gb_has "$m" '--no-tls-validation' && GBA+=(-k)
    gb_has "$m" '--timeout'          && GBA+=(--timeout "${TIMEOUT}s")
    gb_has "$m" '--retry'            && GBA+=(--retry --retry-attempts "$RETRIES")
    if (( RATE > 0 )) && gb_has "$m" '--delay'; then
        GBA+=(--delay "$(( THREADS * 1000 / RATE ))ms")
    fi
}
gb_wild() {   # gb_wild MODE CODE SIZE  (soft-404 / wildcard handling)
    local m=$1 code=$2 size=$3
    [[ -z $code || $code == 404 || $code == 000 ]] && return 0
    if gb_has "$m" '--exclude-length'; then GBA+=(--exclude-length "$size")
    elif gb_has "$m" '--wildcard'; then GBA+=(--wildcard); fi
}

# ---------- jobs ----------
FFUF_HOST=()
job_ffuf() {   # job_ffuf NAME URL WORDLIST [extra ffuf args...]
    local name=$1 url=$2 wl=$3; shift 3
    ffuf -u "$url" -w "$wl" "${FFUF_COMMON[@]}" \
        -o "$OUT/ffuf_$name.json" -of json "$@" >"$LIVE/ffuf_$name.log" 2>/dev/null
}

job_ffuf_v() {   # vhost / subdomain fuzzing: gentle threads, default matcher
    local name=$1 url=$2 wl=$3; shift 3
    ffuf -u "$url" -w "$wl" "${VFFUF_COMMON[@]}" \
        -o "$OUT/ffuf_$name.json" -of json "$@" >"$LIVE/ffuf_$name.log" 2>/dev/null
}

job_gb_dir() {   # job_gb_dir NAME URL WORDLIST [EXTS]
    local name=$1 url=$2 wl=$3 ext=${4:-}
    gb_args dir
    [[ -n $ext ]] && GBA+=(-x "$ext")
    [[ -n $HOSTNAME_FOUND ]] && GBA+=(-H "Host: $HOSTNAME_FOUND")
    (( FOLLOW )) && GBA+=(-r)
    gb_wild dir "${WILD_CODE[$url]:-}" "${WILD_SIZE[$url]:-0}"
    echo "$url" > "$LIVE/gb_$name.base"
    gobuster dir -u "$url" -w "$wl" "${GBA[@]}" >"$LIVE/gb_$name.log" 2>/dev/null
}

job_gb_rec() {   # job_gb_rec NAME URL WORDLIST   (loop-based recursion)
    local name=$1 url=$2 wl=$3 depth prefix tmp d log
    local -a level=("") next=()
    local seen=" "
    log="$LIVE/gb_$name.log"
    : > "$log"; echo "$url" > "$LIVE/gb_$name.base"
    for ((depth=0; depth<=REC_DEPTH; depth++)); do
        next=()
        for prefix in "${level[@]}"; do
            tmp="$LIVE/.rec_${name}_${depth}_${#next[@]}_$RANDOM"
            gb_args dir
            [[ -n $HOSTNAME_FOUND ]] && GBA+=(-H "Host: $HOSTNAME_FOUND")
            (( FOLLOW )) && GBA+=(-r)
            gb_wild dir "${WILD_CODE[$url]:-}" "${WILD_SIZE[$url]:-0}"
            gobuster dir -u "$url$prefix" -w "$wl" "${GBA[@]}" 2>/dev/null \
                | awk -v p="$prefix" '{ if ($0 ~ /^\//) $0 = p $0; print; fflush() }' \
                | tee "$tmp" >> "$log"
            while read -r d; do
                d="${d%/}"
                [[ -z $d || $seen == *" $d "* ]] && continue
                seen+="$d "
                (( ${#next[@]} < MAX_REC_DIRS )) && next+=("$d")
            done < <(strip_ansi < "$tmp" | awk '/Status: *(301|302|307|308)\)/ {print $1}')
        done
        (( ${#next[@]} == 0 )) && break
        level=("${next[@]}")
    done
}

job_gb_vhost() {   # job_gb_vhost NAME URL WORDLIST
    local name=$1 url=$2 wl=$3 vurl rnd size
    vurl=$url
    gb_args vhost
    if gb_has vhost '--domain'; then
        GBA+=(--domain "$DOMAIN")
    else
        vurl=${url/$TARGET/$DOMAIN}
    fi
    gb_has vhost '--append-domain' && GBA+=(--append-domain)
    if gb_has vhost '--exclude-length'; then
        rnd=$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')
        size=$(curl -sk -o /dev/null --max-time 6 -H "Host: $rnd.$DOMAIN" -w '%{size_download}' "$url/" 2>/dev/null)
        [[ -n $size && $size != 0 ]] && GBA+=(--exclude-length "$size")
    fi
    gobuster vhost -u "$vurl" -w "$wl" "${GBA[@]}" >"$LIVE/gb_$name.log" 2>/dev/null
}

job_gb_dns() {   # job_gb_dns NAME WORDLIST
    local name=$1 wl=$2
    gb_args dns
    gb_has dns '--show-ips' && GBA+=(-i)
    [[ -n $DNS_RESOLVER ]] && GBA+=(-r "$DNS_RESOLVER")
    gobuster dns -d "$DOMAIN" -w "$wl" "${GBA[@]}" >"$LIVE/gb_$name.log" 2>/dev/null
}

job_gb_cloud() {   # job_gb_cloud MODE(s3|gcs) WORDLIST
    local mode=$1 wl=$2
    gb_args "$mode"
    gobuster "$mode" -w "$wl" "${GBA[@]}" >"$LIVE/gb_$mode.log" 2>/dev/null
}

# Real DNS A-record brute-force (not HTTP-based like ffuf_sub/ffuf_vhost):
# resolves WORD.DOMAIN via dig against DNS_RESOLVER (target:53 if found open,
# else the system resolver) and logs "Found: fqdn  ip" lines so they flow
# through the same live-tail / summary / /etc/hosts pipeline as everything else.
dns_resolve_one() {
    local word=$1 domain=$2 resolver=$3 log=$4
    [[ -z $word ]] && return 0
    local fqdn="${word}.${domain}"
    local args=(+time=2 +tries=1 +short)
    [[ -n $resolver ]] && args+=("@${resolver%%:*}")
    local ip
    ip=$(dig "${args[@]}" "$fqdn" A 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n1)
    [[ -n $ip ]] && printf 'Found: %s  %s\n' "$fqdn" "$ip" >> "$log"
}
export -f dns_resolve_one

job_dns_brute() {   # job_dns_brute NAME WORDLIST
    local name=$1 wl=$2 log="$LIVE/dnsbrute_$name.log"
    : > "$log"
    grep -v '^[[:space:]]*$' "$wl" \
        | xargs -P "$THREADS" -I{} bash -c 'dns_resolve_one "$1" "$2" "$3" "$4"' _ {} "$DOMAIN" "$DNS_RESOLVER" "$log"
}

# =====================================================================
# 3. Port scan + services
# =====================================================================
echo
echo "${BLD}=== Quick Recon: $TARGET ===${RST}"
echo

nmap_ports()    { grep -oP '\d+(?=/open)' "$1" 2>/dev/null | sort -n | uniq; }
show_services() { grep -E '^[0-9]+/tcp +open' "$1" 2>/dev/null | sed 's/^/   /'; }

# ---- Step 1: quick default scan (top 1000) with scripts + versions: result comes fast
run_simple "Quick scan (top 1000, -sC -sV)..." \
    bash -c "nmap $SCAN_TYPE -sC -sV $NMAP_SPEED -n -Pn --open '$TARGET' -oA '$OUT/nmap/quick' >/dev/null 2>&1"
QUICK_PORTS=$(nmap_ports "$OUT/nmap/quick.gnmap" | paste -sd,)
if [[ -z $QUICK_PORTS ]]; then
    warn "Quick scan found nothing - retrying once with safer timing (VPN can drop packets)..."
    run_simple "Quick scan retry (-T3)..." \
        bash -c "nmap $SCAN_TYPE -sC -sV -T3 -n -Pn --open '$TARGET' -oA '$OUT/nmap/quick' >/dev/null 2>&1"
    QUICK_PORTS=$(nmap_ports "$OUT/nmap/quick.gnmap" | paste -sd,)
fi
if [[ -n $QUICK_PORTS ]]; then
    ok "Quick scan open ports: ${BLD}${QUICK_PORTS}${RST}"
    echo; info "Services:"; show_services "$OUT/nmap/quick.nmap"; echo
fi

# ---- Step 2 (optional, FULL_SCAN=1): sweep all 65535 ports for ports outside the top 1000
EXTRA_PORTS=""
if [[ $FULL_SCAN == 1 ]]; then
    run_simple "Scanning all 65535 ports..." \
        bash -c "nmap $SCAN_TYPE -p- -n -Pn $NMAP_SPEED -v --min-rate 3000 --max-retries 2 --open '$TARGET' -oA '$OUT/nmap/full' >'$LIVE/nmap_sweep.log' 2>&1"
    FULL_PORTS=$(nmap_ports "$OUT/nmap/full.gnmap")
    EXTRA_PORTS=$(comm -13 <(tr ',' '\n' <<<"$QUICK_PORTS" | grep -v '^$' | sort) \
                           <(grep -v '^$' <<<"$FULL_PORTS" | sort) | sort -n | paste -sd,)
    if [[ -n $EXTRA_PORTS ]]; then
        ok "Extra ports (not in top 1000): ${BLD}${EXTRA_PORTS}${RST}"
    else
        info "No extra ports beyond the top 1000."
    fi
fi

PORTS=$(printf '%s\n' ${QUICK_PORTS//,/ } ${EXTRA_PORTS//,/ } | grep -v '^$' | sort -n | uniq | paste -sd,)
NOPORTS=0
if [[ -z "$PORTS" ]]; then
    warn "No open ports found. Host down, VPN not connected, or filtered?  Check: ping -c2 $TARGET ; ip a show tun0"
    if want_any gb_dns gb_s3 gb_gcs; then
        info "Continuing - the selected modules do not need open ports."
        NOPORTS=1
    else
        exit 0
    fi
else
    ok "Open ports to scan in detail: ${BLD}${PORTS}${RST}"
    DETAIL_OPTS="-sC -sV"
    [[ $FAST != 1 ]] && DETAIL_OPTS+=" --version-all"
    [[ $EUID -eq 0 ]] && DETAIL_OPTS+=" -O --traceroute"
    run_simple "Detailed scan on open ports only..." \
        bash -c "nmap $SCAN_TYPE $DETAIL_OPTS $NMAP_SPEED -n -Pn -p '$PORTS' '$TARGET' -oA '$OUT/nmap/detail' >/dev/null 2>&1"
    echo; info "Detailed services:"; show_services "$OUT/nmap/detail.nmap"
    grep -E '^(OS details|Running|Service Info)' "$OUT/nmap/detail.nmap" 2>/dev/null | sed 's/^/   /'
    echo
fi

if [[ -z $DNS_RESOLVER ]] && grep -qE '(^|,)53(,|$)' <<<"$PORTS"; then DNS_RESOLVER="$TARGET:53"; fi

# =====================================================================
# 4. Web targets + hostname
# =====================================================================
WEB_TARGETS=()
SCAN_GNMAP="$OUT/nmap/detail.gnmap"
grep -q '/open/' "$SCAN_GNMAP" 2>/dev/null || SCAN_GNMAP="$OUT/nmap/quick.gnmap"
while IFS= read -r line; do
    port=$(echo "$line" | cut -d/ -f1)
    svc=$(echo "$line" | cut -d/ -f5)
    if [[ "$svc" == *ssl* || "$svc" == *https* ]]; then
        WEB_TARGETS+=("https://$TARGET:$port")
    else
        WEB_TARGETS+=("http://$TARGET:$port")
    fi
done < <(grep -ohP '\d+/open/tcp//[^/]*http[^/]*/' "$SCAN_GNMAP" 2>/dev/null | tr -d ' ')

HOSTNAME_FOUND="$DOMAIN"
CURL_H=()
if [[ ${#WEB_TARGETS[@]} -gt 0 && -z $HOSTNAME_FOUND ]]; then
    info "Enumerating hostname..."
    # 1) nmap http-title / redirect hint
    HOSTNAME_FOUND=$(grep -ohP 'redirect to https?://\K[^/:\s]+' "$OUT"/nmap/quick.nmap "$OUT"/nmap/detail.nmap 2>/dev/null \
        | grep -vP '^\d+\.\d+\.\d+\.\d+$' | head -n1)
    # 2) Location header / body
    if [[ -z $HOSTNAME_FOUND ]]; then
        for url in "${WEB_TARGETS[@]}"; do
            loc=$(curl -sk -o /dev/null --max-time 3 -D - "$url" 2>/dev/null \
                | grep -i '^location:' | sed -E 's/^[Ll]ocation: *//; s/\r//')
            [[ -n "$loc" ]] && HOSTNAME_FOUND=$(echo "$loc" | grep -oP '(?<=://)[^/:]+' | grep -vP '^\d+\.\d+\.\d+\.\d+$')
            [[ -n "$HOSTNAME_FOUND" ]] && break
            body_host=$(curl -sk --max-time 3 "$url" 2>/dev/null | grep -oP '[\w-]+\.(htb|vl|local|thm|lab|corp)' | head -n1)
            [[ -n "$body_host" ]] && HOSTNAME_FOUND="$body_host" && break
        done
    fi
    # 3) anything *.htb / *.local in nmap output
    [[ -z "$HOSTNAME_FOUND" ]] && HOSTNAME_FOUND=$(grep -ohP '[\w.-]+\.(htb|vl|local|thm|lab|corp)' "$OUT"/nmap/*.nmap 2>/dev/null | sort -u | head -n1)
fi

if [[ -n $HOSTNAME_FOUND ]]; then
    ok "Hostname: ${BLD}${HOSTNAME_FOUND}${RST}"
    CURL_H=(-H "Host: $HOSTNAME_FOUND")
    FFUF_HOST=(-H "Host: $HOSTNAME_FOUND")
    if ! grep -qE "^\s*${TARGET//./\\.}\s+.*\b${HOSTNAME_FOUND}\b" /etc/hosts 2>/dev/null; then
        if [[ $EUID -eq 0 ]]; then
            echo "$TARGET    $HOSTNAME_FOUND" >> /etc/hosts && ok "Added to /etc/hosts"
        else
            warn "Not root - scans use Host header instead. Optional: echo '$TARGET $HOSTNAME_FOUND' | sudo tee -a /etc/hosts"
        fi
    fi
elif [[ ${#WEB_TARGETS[@]} -gt 0 ]]; then
    warn "No hostname found, using raw IP for web scans."
fi
[[ -z $DOMAIN ]] && DOMAIN="$HOSTNAME_FOUND"

# domain needed for these modules
if want_any ffuf_vhost ffuf_sub gb_dns gb_vhost dns_brute && [[ -z $DOMAIN ]]; then
    if [[ $AUTO != 1 && -t 0 ]]; then
        read -rp "Domain for vhost/subdomain/dns modules (blank = skip them): " DOMAIN
    fi
    if [[ -z $DOMAIN ]]; then
        warn "No domain known - skipping vhost/subdomain/dns modules."
        drop_mods ffuf_vhost ffuf_sub gb_dns gb_vhost dns_brute
    fi
fi

# web-only modules need a web target
if [[ ${#WEB_TARGETS[@]} -eq 0 ]]; then
    if want_any ffuf_dir ffuf_ext ffuf_vhost ffuf_sub ffuf_get ffuf_post ffuf_rec gb_dir gb_ext gb_vhost gb_rec; then
        warn "No web service found - skipping web modules."
        drop_mods ffuf_dir ffuf_ext ffuf_vhost ffuf_sub ffuf_get ffuf_post ffuf_rec gb_dir gb_ext gb_vhost gb_rec
    fi
fi
[[ -z $SEL ]] && { warn "Nothing left to run."; exit 0; }

# =====================================================================
# 5. Smart prep: wildcard probe, extension detection, tool flags
# =====================================================================
declare -A WILD_CODE WILD_SIZE EXTS

probe_url() {
    local url=$1 rnd out
    rnd=$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')
    out=$(curl -sk -o /dev/null --max-time 6 "${CURL_H[@]}" -w '%{http_code} %{size_download}' "$url/$rnd" 2>/dev/null)
    WILD_CODE[$url]=${out%% *}
    WILD_SIZE[$url]=${out##* }
    if [[ -n ${WILD_CODE[$url]} && ${WILD_CODE[$url]} != 404 && ${WILD_CODE[$url]} != 000 ]]; then
        warn "Wildcard/soft-404 on $url (random path -> ${WILD_CODE[$url]}, ${WILD_SIZE[$url]}B) - filtering enabled"
    fi
}

detect_exts() {
    local url=$1 blob extra="" base="txt,bak,zip,html,conf,old"
    if [[ -n $EXT_LIST ]]; then EXTS[$url]=$EXT_LIST; return; fi
    blob=$(curl -skiL --max-time 6 "${CURL_H[@]}" "$url/" 2>/dev/null | head -c 20000)
    grep -qiE 'x-powered-by: *php|phpsessid|\.php' <<<"$blob" && extra+=",php,phtml,inc"
    grep -qiE 'asp\.net|\.aspx|microsoft-iis|\.asp' <<<"$blob" && extra+=",asp,aspx,config"
    grep -qiE 'jsessionid|tomcat|jetty|\.jsp' <<<"$blob" && extra+=",jsp,do,action"
    [[ -z $extra ]] && extra=",php"
    EXTS[$url]=$(tr ',' '\n' <<<"${base}${extra}" | awk 'NF && !s[$0]++' | paste -sd, -)
}

check_git() {   # check_git URL - direct check, not wordlist-dependent
    local url=$1 code
    code=$(curl -sk -o /dev/null --max-time 6 "${CURL_H[@]}" -w '%{http_code}' "$url/.git/HEAD" 2>/dev/null)
    if [[ $code == 200 ]]; then
        ok "Exposed .git repo: $url/.git/  (HEAD -> 200)"
        echo "$url/.git/" >> "$LIVE/gitcheck.log"
    fi
}

if [[ ${#WEB_TARGETS[@]} -gt 0 ]]; then
    for url in "${WEB_TARGETS[@]}"; do
        probe_url "$url"
        check_git "$url"
        want_any ffuf_ext gb_ext && { detect_exts "$url"; info "Extensions for $url: ${EXTS[$url]}"; }
    done
fi
want_any ffuf_dir ffuf_ext ffuf_vhost ffuf_sub ffuf_get ffuf_post ffuf_rec && { build_ffuf_common; build_vffuf_common; }
want_any gb_dir gb_ext gb_dns gb_vhost gb_rec gb_s3 gb_gcs && load_gb_help

# gobuster vhost needs name resolution unless --domain is supported
if want gb_vhost && ! gb_has vhost '--domain' && ! getent hosts "$DOMAIN" >/dev/null 2>&1; then
    warn "gobuster vhost: '$DOMAIN' does not resolve and this gobuster lacks --domain. Add it to /etc/hosts. Skipping gb_vhost."
    drop_mods gb_vhost
fi
if want_any gb_dns dns_brute && [[ -z $DNS_RESOLVER ]]; then
    warn "DNS modules: target has no DNS (port 53) open - using system resolver, results may be empty."
fi

# =====================================================================
# 6. Queue stage A (everything that needs no discovery) and run in parallel
# =====================================================================
# ---- Stage 0: vhost / subdomain fuzzing first and alone (no other load, so -ac calibrates correctly)
if want_any ffuf_vhost ffuf_sub; then
    for url in "${WEB_TARGETS[@]}"; do
        safe=$(tr -c 'A-Za-z0-9\n' '_' <<<"$url")
        want ffuf_vhost && queue job_ffuf_v "vhost_$safe" "$url/" "$DNS_WL" -H "Host: FUZZ.$DOMAIN"
    done
    want ffuf_sub && [[ ${#WEB_TARGETS[@]} -gt 0 ]] && queue job_ffuf_v "sub_all" "http://FUZZ.$DOMAIN/" "$DNS_WL"
    if (( ${#QUEUE[@]} > 0 )); then
        info "VHost/subdomain fuzzing first ($VHOST_THREADS threads, -ac, default matcher)..."
        run_queue "VHost enumeration"
    fi
fi

for url in "${WEB_TARGETS[@]}"; do
    safe=$(tr -c 'A-Za-z0-9\n' '_' <<<"$url")
    ext="${EXTS[$url]:-}"
    ffext=$(sed -E 's/(^|,)/\1./g' <<<"$ext")

    want ffuf_dir   && queue job_ffuf "dir_$safe"   "$url/FUZZ" "$DIR_WL" "${FFUF_HOST[@]}"
    want ffuf_ext   && queue job_ffuf "ext_$safe"   "$url/FUZZ" "$DIR_WL" -e "$ffext" "${FFUF_HOST[@]}"
    want ffuf_rec   && queue job_ffuf "rec_$safe"   "$url/FUZZ" "$DIR_WL" -recursion -recursion-depth "$REC_DEPTH" "${FFUF_HOST[@]}"
    want gb_dir     && queue job_gb_dir   "dir_$safe"   "$url" "$DIR_WL" ""
    want gb_ext     && queue job_gb_dir   "ext_$safe"   "$url" "$DIR_WL" "$ext"
    want gb_rec     && queue job_gb_rec   "rec_$safe"   "$url" "$DIR_WL"
    want gb_vhost   && queue job_gb_vhost "vhost_$safe" "$url" "$DNS_WL"
done
want gb_dns     && queue job_gb_dns "dns" "$DNS_WL"
want dns_brute  && queue job_dns_brute "dnsbrute" "$DNS_WL"
want gb_s3      && queue job_gb_cloud s3  "$BUCKET_WL"
want gb_gcs     && queue job_gb_cloud gcs "$BUCKET_WL"

if (( ${#QUEUE[@]} > 0 )); then
    info "Running ${#QUEUE[@]} jobs ($MAXJOBS in parallel, $THREADS threads each)..."
    run_queue "Enumerating"
fi

# =====================================================================
# 7. Stage B: parameter discovery on pages found in stage A
# =====================================================================
discover_pages() {
    python3 - "$OUT" "${1:-3}" <<'PY'
import glob, json, os, re, sys
out, limit = sys.argv[1], int(sys.argv[2])
ansi = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')
cands = {}
def consider(url, status):
    path = url.split('?')[0].split('#')[0]
    last = path.rsplit('/', 1)[-1]
    if str(status) in ('200', '401', '405', '500') and re.search(r'\.(php|asp|aspx|jsp|do|action)$', last):
        cands[path] = 1
for f in glob.glob(os.path.join(out, 'ffuf_*.json')):
    kind = os.path.basename(f).rsplit('.', 1)[0].split('_')[1]
    if kind not in ('dir', 'ext', 'rec'): continue
    try:
        for r in json.load(open(f)).get('results', []):
            consider(r.get('url', ''), r.get('status'))
    except Exception: pass
for f in glob.glob(os.path.join(out, 'live', 'gb_*.log')):
    kind = os.path.basename(f).rsplit('.', 1)[0].split('_')[1]
    if kind not in ('dir', 'ext', 'rec'): continue
    base = ''
    bf = f[:-4] + '.base'
    if os.path.exists(bf): base = open(bf).read().strip().rstrip('/')
    for line in open(f, errors='ignore'):
        m = re.match(r'^(/\S*)\s+\(Status:\s*(\d+)\)', ansi.sub('', line))
        if m: consider(base + m.group(1), m.group(2))
login = re.compile(r'login|signin|auth|contact|register|search|index', re.I)
ordered = sorted(cands, key=lambda u: (0 if login.search(u) else 1, u))
for u in ordered[:limit]: print(u)
PY
}

if want_any ffuf_get ffuf_post; then
    PAGES=()
    if [[ -n $PARAM_PATH ]]; then
        PAGES=("${WEB_TARGETS[0]}$PARAM_PATH")
    else
        mapfile -t PAGES < <(discover_pages 3)
        [[ ${#PAGES[@]} -eq 0 ]] && PAGES=("${WEB_TARGETS[0]}/")
        info "Parameter fuzzing pages: ${PAGES[*]}"
    fi
    for page in "${PAGES[@]}"; do
        psafe=$(tr -c 'A-Za-z0-9\n' '_' <<<"$page")
        want ffuf_get  && queue job_ffuf "get_$psafe"  "$page?FUZZ=test" "$PARAM_WL" "${FFUF_HOST[@]}"
        want ffuf_post && queue job_ffuf "post_$psafe" "$page" "$PARAM_WL" -X POST -d 'FUZZ=test' \
                                -H 'Content-Type: application/x-www-form-urlencoded' "${FFUF_HOST[@]}"
    done
    run_queue "Parameter discovery"
fi

# =====================================================================
# 8. Final summary (dedup, filtered, JSON)
# =====================================================================
summary() {
    MC="$MC" FC="$FC" DOMAIN="$DOMAIN" python3 - "$OUT" <<'PY'
import base64, glob, json, os, re, sys
out = sys.argv[1]
ansi = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')
MC = {x for x in os.environ.get('MC', '').split(',') if x}
FC = {x for x in os.environ.get('FC', '').split(',') if x}
DOMAIN = os.environ.get('DOMAIN', '')
def okst(s):
    s = str(s)
    return (not MC or s in MC) and s not in FC
def dec(v):
    try: return base64.b64decode(v, validate=True).decode('utf-8')
    except Exception: return v

paths, vhosts, subs, dns, params, buckets, dns_resolved = {}, {}, {}, {}, {}, [], {}
git_repos = sorted(set(
    l.strip() for l in open(os.path.join(out, 'live', 'gitcheck.log'), errors='ignore')
    if l.strip()
)) if os.path.exists(os.path.join(out, 'live', 'gitcheck.log')) else []

for f in sorted(glob.glob(os.path.join(out, 'ffuf_*.json'))):
    kind = os.path.basename(f).rsplit('.', 1)[0].split('_')[1]
    try: results = json.load(open(f)).get('results', [])
    except Exception: continue
    for r in results:
        st, ln, url = r.get('status'), r.get('length'), r.get('url', '')
        word = dec((r.get('input') or {}).get('FUZZ', ''))
        if kind in ('dir', 'ext', 'rec'):
            paths.setdefault(url.rstrip('/'), (st, ln, 'ffuf'))
        elif kind == 'vhost':
            h = r.get('host') or ''
            name = h if (h and DOMAIN and h.endswith(DOMAIN)) else f'{word}.{DOMAIN}'
            vhosts.setdefault(name, (st, ln))
        elif kind == 'sub':
            host = re.sub(r'^https?://([^/]+).*$', r'\1', url)
            subs.setdefault(host, (st, ln))
        elif kind in ('get', 'post'):
            page = url.split('?')[0]
            params.setdefault((kind.upper(), page), {})[word] = (st, ln)

for f in sorted(glob.glob(os.path.join(out, 'live', 'gb_*.log'))):
    kind = os.path.basename(f).rsplit('.', 1)[0].split('_')[1]
    base = ''
    bf = f[:-4] + '.base'
    if os.path.exists(bf): base = open(bf).read().strip().rstrip('/')
    for line in open(f, errors='ignore'):
        line = ansi.sub('', line.replace('\r', '\n')).strip()
        if not line: continue
        if kind in ('dir', 'ext', 'rec'):
            m = re.match(r'^(/\S*)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?', line)
            if m and okst(m.group(2)):
                paths.setdefault((base + m.group(1)).rstrip('/'), (int(m.group(2)), m.group(3) or '?', 'gobuster'))
        elif kind == 'vhost':
            m = re.search(r'Found:\s+(\S+)\s+\(?Status:\s*(\d+)\)?(?:\s*\[Size:\s*(\d+)\])?', line)
            if m: vhosts.setdefault(m.group(1), (m.group(2), m.group(3) or '?'))
        elif kind == 'dns':
            m = re.search(r'Found:\s+(.+)$', line)
            if m: dns.setdefault(m.group(1).strip(), 1)
        elif kind in ('s3', 'gcs'):
            if 'http' in line and line not in buckets: buckets.append(line)

for f in sorted(glob.glob(os.path.join(out, 'live', 'dnsbrute_*.log'))):
    for line in open(f, errors='ignore'):
        m = re.match(r'^Found:\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)', line.strip())
        if m: dns_resolved.setdefault(m.group(1), m.group(2))

def section(title, rows):
    print(f'\n== {title} ({len(rows)}) ==')
    if not rows: print('   (none)')
    for r in rows: print('   ' + r)

section('Directories / files', [
    f'[{v[0]}] {k}  [Size: {v[1]}]  ({v[2]})'
    for k, v in sorted(paths.items(), key=lambda kv: (str(kv[1][0]), kv[0]))])
section('VHosts', [f'{k}  [Status: {v[0]}] [Size: {v[1]}]' for k, v in sorted(vhosts.items())])
section('Subdomains (HTTP)', [f'{k}  [Status: {v[0]}] [Size: {v[1]}]' for k, v in sorted(subs.items())])
section('Subdomains (DNS)', sorted(dns))
section('Subdomains (DNS brute-force, resolved)', [f'{h}  -> {ip}' for h, ip in sorted(dns_resolved.items())])
rows = []
for (method, page), d in sorted(params.items()):
    for w, (st, ln) in sorted(d.items()):
        rows.append(f'{method} {page}  param={w}  [Status: {st}] [Size: {ln}]')
section('Parameters', rows)
section('Buckets', buckets)
section('Exposed .git repos', git_repos)

json.dump({
    'paths': [{'url': k, 'status': v[0], 'size': v[1], 'tool': v[2]} for k, v in sorted(paths.items())],
    'vhosts': [{'host': k, 'status': v[0], 'size': v[1]} for k, v in sorted(vhosts.items())],
    'subdomains_http': [{'host': k, 'status': v[0], 'size': v[1]} for k, v in sorted(subs.items())],
    'subdomains_dns': sorted(dns),
    'subdomains_dns_resolved': [{'host': h, 'ip': ip} for h, ip in sorted(dns_resolved.items())],
    'parameters': [{'method': m, 'page': p, 'param': w, 'status': s, 'size': l}
                   for (m, p), d in sorted(params.items()) for w, (s, l) in sorted(d.items())],
    'buckets': buckets,
    'git_repos': git_repos,
}, open(os.path.join(out, 'results.json'), 'w'), indent=2)
PY
}

echo
echo "${BLD}=== Summary ===${RST}"
summary

# vhosts -> /etc/hosts (root adds them, otherwise print a ready command)
FOUND_VH=()
[[ -s $OUT/results.json ]] && mapfile -t FOUND_VH < <(python3 -c "import json; [print(v['host']) for v in json.load(open('$OUT/results.json'))['vhosts']]" 2>/dev/null)
if (( ${#FOUND_VH[@]} > 0 )); then
    if [[ $EUID -eq 0 ]]; then
        for vh in "${FOUND_VH[@]}"; do
            grep -qF "$vh" /etc/hosts 2>/dev/null || { echo "$TARGET    $vh" >> /etc/hosts; ok "Added $vh to /etc/hosts"; }
        done
    else
        echo
        warn "Add the vhosts to /etc/hosts:"
        echo "   echo '$TARGET $DOMAIN ${FOUND_VH[*]}' | sudo tee -a /etc/hosts"
    fi
fi

# DNS-brute discovered hosts (real resolved A-records) -> /etc/hosts
declare -A FOUND_DNSB
if [[ -s $OUT/results.json ]]; then
    while IFS=$'\t' read -r h i; do [[ -n $h ]] && FOUND_DNSB[$h]=$i; done < <(python3 -c "
import json
d = json.load(open('$OUT/results.json'))
for e in d.get('subdomains_dns_resolved', []):
    print(f\"{e['host']}\t{e['ip']}\")
" 2>/dev/null)
fi
if (( ${#FOUND_DNSB[@]} > 0 )); then
    if [[ $EUID -eq 0 ]]; then
        for vh in "${!FOUND_DNSB[@]}"; do
            grep -qF "$vh" /etc/hosts 2>/dev/null || { echo "${FOUND_DNSB[$vh]}    $vh" >> /etc/hosts; ok "Added $vh (${FOUND_DNSB[$vh]}) to /etc/hosts"; }
        done
    else
        echo
        warn "Add DNS-brute-resolved hosts to /etc/hosts:"
        for vh in "${!FOUND_DNSB[@]}"; do
            echo "   echo '${FOUND_DNSB[$vh]} $vh' | sudo tee -a /etc/hosts"
        done
    fi
fi

# =====================================================================
# 9. Save?
# =====================================================================
echo
echo "${BLD}=== Done ===${RST}"
if [[ -t 0 && $AUTO != 1 ]]; then
    read -rp "Save these results to disk? [y/N]: " SAVE_ANS
else
    SAVE_ANS=n
fi
if [[ "$SAVE_ANS" =~ ^[Yy]$ ]]; then
    DEST="recon_${TARGET}_$(date +%F_%H%M%S)"
    mv "$OUT" "$DEST" && { KEEP=1; ok "Saved to: $DEST/  (results.json, ffuf_*.json, live/*.log, nmap/)"; }
else
    info "Discarding results (not saved)."
fi
