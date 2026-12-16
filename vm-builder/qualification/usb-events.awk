# Match only this session. -108 is expected exclusively while disconnecting.
index($0,id " start") { started=1; active=1; next }
!started || ended { next }
index($0,id " end") { ended=1; next }
index($0,id " teardown") { active=0; next }
index($0,id " active") { active=1; next }
/End Point Request ERROR:/ {
    if (!active && /End Point Request ERROR: -108([^0-9]|$)/) expected++
    else unexpected++
}
END {
    print "disconnect=" expected+0
    print "unexpected=" unexpected+0
    exit (!started || !ended || unexpected>0)
}
