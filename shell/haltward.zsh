# Haltward shell add-on for zsh. Checks each line when it is entered, before it runs.
[[ -o interactive && -z ${__haltward_bin-} ]] || return 0
typeset -g __haltward_bin=${${(%):-%x}:A:h:h}/haltward
# Inside a Mac app the program has a folder of its own.
[[ -x $__haltward_bin ]] || __haltward_bin=${__haltward_bin:h:h}/MacOS/haltward

__haltward_check() {
  emulate -L zsh
  # Other prompts, such as `vared`, are not commands.
  [[ $CONTEXT == (start|cont) && $BUFFER == *[![:space:]]* && -x $__haltward_bin ]] || return 0
  local said stop
  # PREBUFFER has the earlier lines of an unfinished command.
  said=$(print -rn -- "$PREBUFFER$BUFFER" | "$__haltward_bin" check-command --hook 2>/dev/null)
  stop=$?
  [[ -n $said ]] && print -r -- $'\n'"$said"
  (( stop == 1 )) && BUFFER=
  return 0
}
autoload -Uz add-zle-hook-widget
zle -N __haltward_check
add-zle-hook-widget line-finish __haltward_check
