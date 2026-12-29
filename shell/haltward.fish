# Haltward shell add-on for fish. Checks each line when it is entered, before it runs.
status is-interactive; and not set -q __haltward_bin; or exit 0
set -g __haltward_bin (path resolve (status dirname)/../haltward)
# Inside a Mac app the program has a folder of its own.
test -x $__haltward_bin; or set -g __haltward_bin (path resolve (status dirname)/../../MacOS/haltward)

# Runs before `execute`, which does nothing with an empty line.
function __haltward_check
    set -l line (commandline | string collect)
    test -x $__haltward_bin; and string match -qr '\S' -- $line; or return
    set -l said (printf '%s' $line | $__haltward_bin check-command --hook 2>/dev/null)
    set -l stop $pipestatus[-1]
    if test -n "$said"
        printf '\n%s' $said
        printf '\n'
        commandline -f repaint
    end
    test "$stop" = 1; and commandline -r ''
end

for __haltward_mode in default insert
    # Both in one binding, so keys typed meanwhile cannot come between. Fish 3 knows keys only by their codes.
    bind -M $__haltward_mode enter __haltward_check execute 2>/dev/null
    or bind -M $__haltward_mode \r __haltward_check execute
end
set -e __haltward_mode
