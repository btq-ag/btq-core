GUI settings location on macOS
------------------------------

`btq-qt` now uses `bitcoinquantum.com` as its Qt organization domain, replacing
`btq.org`, a domain the project does not hold. On macOS, Qt names the GUI
preferences file after this domain, so settings move from
`~/Library/Preferences/org.btq.BTQ-Qt*.plist` to
`~/Library/Preferences/com.bitcoinquantum.BTQ-Qt*.plist`.

On first start, `btq-qt` copies each network's existing settings to the new
file. The old file is left in place, so an older `btq-qt` still finds its
settings. Windows and Linux are unaffected: they locate settings by
organization name, which has not changed. (BTQ-288)
