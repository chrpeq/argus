# Adding the office printer

The printer speaks IPP Everywhere, so no vendor driver is needed. Find it with
`lpinfo --include-schemes dnssd -v`, then add it:

    lpadmin -p office -E -v ipp://printer.example.org/ipp/print -m everywhere
    lpoptions -d office

Print a test page with `lp -d office /usr/share/cups/data/testprint` and check the queue with
`lpstat -t`.
