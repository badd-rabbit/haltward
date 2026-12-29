# Haltward shell add-on for bash. Checks each line when it is entered, before it runs.
[ -n "${BASH_VERSION-}" ] || return 0
case $- in *i*) ;; *) return 0 ;; esac
[ -z "${__haltward_bin-}" ] || return 0
__haltward_bin=$(builtin cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd -P)/haltward
# Inside a Mac app the program has a folder of its own.
[ -x "$__haltward_bin" ] || __haltward_bin=${__haltward_bin%/*/haltward}/MacOS/haltward

# Prints what Haltward says. Fails only when the text must not run.
__haltward_ask() {
  [[ $1 == *[![:space:]]* && -x $__haltward_bin ]] || return 0
  local said stop
  said=$(printf '%s' "$1" | "$__haltward_bin" check-command --hook 2>/dev/null)
  stop=$?
  [[ -z $said ]] || printf '%s\n' "$said"
  [[ $stop != 1 ]]
}

if ((BASH_VERSINFO[0] >= 4)); then
  __haltward_line() {
    __haltward_ask "$READLINE_LINE" || { READLINE_LINE= READLINE_POINT=0; }
  }
  for __haltward_map in emacs vi-insert vi-command; do
    bind -m $__haltward_map -x '"\C-x\C-_h": __haltward_line'
    bind -m $__haltward_map '"\C-x\C-_j": accept-line'
    bind -m $__haltward_map '"\C-m": "\C-x\C-_h\C-x\C-_j"'
    bind -m $__haltward_map '"\C-j": "\C-x\C-_h\C-x\C-_j"'
  done
  unset __haltward_map
elif [[ -z $(trap -p DEBUG) ]]; then
  # Bash 3.2, which comes with macOS, cannot change a line. Here a DEBUG trap skips its commands instead.
  # It is armed after each prompt and asks once per line, so loops stay fast.
  __haltward_state=idle
  __haltward_idle() { __haltward_state=idle; }
  __haltward_arm() { __haltward_last=$(HISTTIMEFORMAT='' builtin history 1); __haltward_state=armed; }
  __haltward_debug() {
    case $__haltward_state in
      idle) return 0 ;;
      stopped) [[ $BASH_COMMAND == __haltward_idle || ${FUNCNAME[1]-} == __haltward_idle ]]; return ;;
    esac
    __haltward_state=idle
    local line
    line=$(HISTTIMEFORMAT='' builtin history 1)
    # Lines that are kept out of the history are only seen one command at a time.
    if [[ $line == "$__haltward_last" ]]; then line=$BASH_COMMAND; else line=${line#*[0-9]  }; fi
    __haltward_ask "$line" && return 0
    __haltward_state=stopped
    return 1
  }
  PROMPT_COMMAND="__haltward_idle${PROMPT_COMMAND:+; ${PROMPT_COMMAND%;}}; __haltward_arm"
  shopt -s extdebug
  trap '__haltward_debug' DEBUG
fi
