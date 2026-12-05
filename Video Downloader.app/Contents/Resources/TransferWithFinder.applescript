on run paths
    if (count paths) is not 2 then error "Expected a destination folder and source item."
    set destinationFolder to (POSIX file (item 1 of paths)) as alias
    set sourceItem to (POSIX file (item 2 of paths)) as alias
    with timeout of 604800 seconds
        set finderID to "com.apple.finder"
        tell application id finderID
            activate
            set copiedItem to «event coreclon» sourceItem given «class insh»:destinationFolder
            return POSIX path of (copiedItem as alias)
        end tell
    end timeout
end run
