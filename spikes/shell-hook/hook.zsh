haltward-accept-line() {
  if [[ $BUFFER == *EVILMARK* ]]; then zle -I; print -r -- "Haltward stopped this command."; BUFFER=""; zle reset-prompt; return 0; fi
  zle .accept-line
}
zle -N accept-line haltward-accept-line
