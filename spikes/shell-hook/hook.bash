# Works on bash 3.2: a DEBUG trap that returns non-zero under extdebug skips the command.
shopt -s extdebug
__hw() { local l; l=$(HISTTIMEFORMAT= builtin history 1); [[ $l == *EVILMARK* ]] && { echo "Haltward stopped this command."; return 1; }; return 0; }
trap '__hw' DEBUG
