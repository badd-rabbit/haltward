function __hw_enter
    if string match -q '*EVILMARK*' -- (commandline | string collect)
        commandline -r ''
        printf '\nHaltward stopped this command.\n'
        commandline -f repaint
        return
    end
    commandline -f execute
end
bind enter __hw_enter
