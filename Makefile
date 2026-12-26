# Build as your user with `make`, then install as root with `sudo make install`.
# install only copies files; it never builds, so cargo never runs as root.

PREFIX ?= /usr
BINDIR ?= $(PREFIX)/bin
UNITDIR ?= $(PREFIX)/lib/systemd/system
DOCDIR ?= $(PREFIX)/share/doc/wifid
DBUSDIR ?= $(PREFIX)/share/dbus-1/system.d
DESTDIR ?=

BINS := target/release/wifid target/release/wifictl
UNITS := systemd/wifid.service systemd/wifid.socket systemd/wifid-wait-online.service

.PHONY: all install uninstall

all:
	cargo build --release --locked

install:
	@for f in $(BINS); do test -x $$f || { echo "$$f is missing; run make first" >&2; exit 1; }; done
	install -Dm755 -t $(DESTDIR)$(BINDIR) $(BINS)
	install -dm755 $(DESTDIR)$(UNITDIR)
	for u in $(UNITS); do \
		sed 's|/usr/bin/|$(BINDIR)/|g' $$u > $(DESTDIR)$(UNITDIR)/$$(basename $$u); \
		chmod 644 $(DESTDIR)$(UNITDIR)/$$(basename $$u); \
	done
	install -Dm644 -t $(DESTDIR)$(DBUSDIR) dbus/wifid.conf
	install -Dm644 -t $(DESTDIR)$(DOCDIR) docs/design.md

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/wifid $(DESTDIR)$(BINDIR)/wifictl
	for u in $(UNITS); do rm -f $(DESTDIR)$(UNITDIR)/$$(basename $$u); done
	rm -f $(DESTDIR)$(DBUSDIR)/wifid.conf
	rm -rf $(DESTDIR)$(DOCDIR)
