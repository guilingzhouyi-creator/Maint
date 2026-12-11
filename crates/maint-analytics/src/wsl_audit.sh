#!/bin/bash
set -u

_expand_ws() {
  case "$1" in
    "~"*) printf '%s\n' "$HOME${1#\~}" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

echo "SECTION=M3"
df -BG --output=used,size,avail,pcent / | awk 'NR==2 {print "WSL_USED_GB=" $1 "|WSL_SIZE_GB=" $2 "|WSL_AVAIL_GB=" $3 "|WSL_USE_PCT=" $4}'

echo "SECTION=M4"
_dev_bytes=0
_old_ifs="$IFS"
IFS=':'
for _raw_ws in ${MAINT_WSL_WORKSPACES:-}; do
  [ -z "$_raw_ws" ] && continue
  _ws=$(_expand_ws "$_raw_ws")
  if [ -d "$_ws" ]; then
    _b=$(du -sb "$_ws" 2>/dev/null | awk '{print $1}')
    _dev_bytes=$((_dev_bytes + ${_b:-0}))
  fi
done
IFS="$_old_ifs"
echo "DEV_BYTES=${_dev_bytes}"

echo "SECTION=M5"
_db_found=0
IFS=':'
for _raw_db in ${MAINT_WSL_DB_PROBES:-}; do
  [ -z "$_raw_db" ] && continue
  _dbp=$(_expand_ws "$_raw_db")
  if [ -f "$_dbp" ]; then
    sz=$(stat -c%s "$_dbp" 2>/dev/null || echo 0)
    ev=$(python3 -c "import pathlib,sqlite3,sys;u=f'file:{pathlib.Path(sys.argv[1]).as_posix()}?mode=ro';c=sqlite3.connect(u,uri=True,timeout=0.6);print(c.execute('SELECT COUNT(*) FROM event').fetchone()[0]);c.close()" "$_dbp" 2>/dev/null || echo -1)
    echo "WSL_OC_BYTES=$sz|WSL_OC_EVENT=$ev"
    _db_found=1
    break
  fi
done
IFS="$_old_ifs"
if [ "$_db_found" -eq 0 ]; then
  echo "WSL_OC_BYTES=0|WSL_OC_EVENT=0"
fi

echo "SECTION=B1"
_def_branch="${MAINT_WSL_DEFAULT_BRANCH:-main}"
IFS=':'
for _raw_ws in ${MAINT_WSL_WORKSPACES:-}; do
  [ -z "$_raw_ws" ] && continue
  _ws=$(_expand_ws "$_raw_ws")
  [ -d "$_ws" ] || continue
  for d in "$_ws"/*/; do
    [ -e "${d}.git" ] || continue
    name=$(basename "$d")
    git_type="wt"
    [ -d "${d}.git" ] && git_type="main"
    cd "$d" || continue
    common_dir=$(git rev-parse --git-common-dir 2>/dev/null || echo "")
    main_repo=$(cd "$(dirname "$common_dir")" 2>/dev/null && pwd || echo "$d")
    last=$(git log -1 --format=%cd --date=short 2>/dev/null || echo "?")
    dirty=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')
    merged="?"
    if git rev-parse --verify "origin/${_def_branch}" >/dev/null 2>&1; then
      git merge-base --is-ancestor HEAD "origin/${_def_branch}" 2>/dev/null && merged=yes || merged=no
    elif git rev-parse --verify "${_def_branch}" >/dev/null 2>&1; then
      git merge-base --is-ancestor HEAD "${_def_branch}" 2>/dev/null && merged=yes || merged=no
    fi
    bytes=$(du -sb "$d" 2>/dev/null | awk '{print $1}')
    echo "WT|$name|${bytes:-0}|$last|$dirty|$merged|$git_type|$main_repo"
  done
done
IFS="$_old_ifs"

echo "SECTION=B2"
IFS=':'
for _raw_ws in ${MAINT_WSL_WORKSPACES:-}; do
  [ -z "$_raw_ws" ] && continue
  _ws=$(_expand_ws "$_raw_ws")
  if [ -d "$_ws" ]; then
    find "$_ws" -maxdepth 5 -type d -name target -prune -exec du -sb {} + 2>/dev/null | sort -rn | awk '{print "WSL_TARGET|" $2 "|" $1}'
  fi
done
IFS="$_old_ifs"

echo "SECTION=A10_WSL"
if [ -d "$HOME/.vscode-server" ]; then
  vsc_total=$(du -sb "$HOME/.vscode-server" 2>/dev/null | awk '{print $1}')
  echo "WSL_VSC_TOTAL=${vsc_total:-0}"
  if [ -d "$HOME/.vscode-server/data/CachedExtensionVSIXs" ]; then
    vsix_b=$(du -sb "$HOME/.vscode-server/data/CachedExtensionVSIXs" 2>/dev/null | awk '{print $1}')
    [ "${vsix_b:-0}" -gt 10485760 ] && echo "WSL_VSC_VSIX=${vsix_b}"
  fi
  for sub in "$HOME/.vscode-server/bin" "$HOME/.vscode-server/cli/servers"; do
    [ -d "$sub" ] || continue
    cnt=$(find "$sub" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
    if [ "$cnt" -gt 1 ]; then
      old_bytes=$(ls -1dt "$sub"/*/ 2>/dev/null | tail -n +2 | xargs -r du -sbc 2>/dev/null | tail -1 | awk '{print $1}')
      [ "${old_bytes:-0}" -gt 0 ] && echo "WSL_VSC_OLD|$sub|$((cnt - 1))|${old_bytes:-0}"
    fi
  done
fi

echo "SECTION=B3"
for p in "$HOME/.cache"/* "$HOME/.npm"; do
  [ -e "$p" ] || continue
  b=$(du -sb "$p" 2>/dev/null | awk '{print $1}')
  [ "${b:-0}" -gt 10485760 ] && echo "CACHE|$p|${b:-0}"
done
if [ -d "$HOME/.local/share/pnpm" ]; then
  pnpm_b=$(du -sb "$HOME/.local/share/pnpm" 2>/dev/null | awk '{print $1}')
  [ "${pnpm_b:-0}" -gt 20971520 ] && echo "WSL_PNPM|$HOME/.local/share/pnpm|${pnpm_b}"
fi
if [ -d "$HOME/.nvm/versions/node" ]; then
  nvm_cnt=$(find "$HOME/.nvm/versions/node" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
  if [ "$nvm_cnt" -gt 1 ]; then
    nvm_old=$(ls -1dt "$HOME/.nvm/versions/node"/*/ 2>/dev/null | tail -n +2 | xargs -r du -sbc 2>/dev/null | tail -1 | awk '{print $1}')
    [ "${nvm_old:-0}" -gt 0 ] && echo "WSL_NVM_OLD|$HOME/.nvm/versions/node|$((nvm_cnt - 1))|${nvm_old}"
  fi
fi
if [ -d "/var/cache/apt/archives" ]; then
  apt_b=$(du -sb /var/cache/apt/archives 2>/dev/null | awk '{print $1}')
  [ "${apt_b:-0}" -gt 20971520 ] && echo "APT_CACHE|/var/cache/apt/archives|${apt_b:-0}"
fi
npm_bin=$(command -v npm 2>/dev/null || true)
echo "NPM_BIN=${npm_bin:-NONE}"

echo "SECTION=B4"
IFS=':'
for _raw_tp in ${MAINT_WSL_TEMP_PATTERNS:-}; do
  [ -z "$_raw_tp" ] && continue
  _tp=$(_expand_ws "$_raw_tp")
  [ -e "$_tp" ] || continue
  b=$(du -sb "$_tp" 2>/dev/null | awk '{print $1}')
  echo "AGENT_TMP|$_tp|${b:-0}"
done
IFS="$_old_ifs"

echo "SECTION=B5"
if [ -d "$HOME/.local/share/uv/python" ]; then
  uv_py=$(du -sb "$HOME/.local/share/uv/python" 2>/dev/null | awk '{print $1}')
  echo "UV_PY_BYTES=${uv_py:-0}"
fi
IFS=':'
for _raw_ws in ${MAINT_WSL_WORKSPACES:-}; do
  [ -z "$_raw_ws" ] && continue
  _ws=$(_expand_ws "$_raw_ws")
  if [ -d "$_ws" ]; then
    find "$_ws" -maxdepth 4 -name '.venv' -type d 2>/dev/null | while read -r v; do
      echo "VENV|$v"
    done
    grep -rn "python3 -m venv" "$_ws"/*/README* 2>/dev/null | head -10 | while read -r g; do
      echo "VENV_VIOLATION|$g"
    done
  fi
done
IFS="$_old_ifs"

echo "SECTION=C6_NET"
ip -brief addr 2>/dev/null | awk '{out=$1 "|" $2; for(i=3;i<=NF;i++) out=out "|" $i; print "WSL_NET_IF|" out}'
ip route show default 2>/dev/null | head -5 | while read -r r; do echo "WSL_NET_ROUTE|$r"; done
grep '^nameserver ' /etc/resolv.conf 2>/dev/null | awk '{print "WSL_NET_DNS|" $2}'
ss -tulnp 2>/dev/null | awk 'NR>1 {printf "WSL_NET_PORT|%s|%s|%s|%s\n",$1,$2,$5,$7}'
