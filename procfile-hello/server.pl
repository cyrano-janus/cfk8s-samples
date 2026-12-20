#!/usr/bin/perl
# Kleinster HTTP-Server fuer procfile-hello: liefert index.html auf jede Anfrage.
# Perl statt python3, weil der Standard-Stack cflinuxfs5 (Ubuntu 24.04) kein python3 mitbringt,
# wohl aber perl (gemessen 2026-12-20). Nur Kernmodule; kein Sprach-Buildpack noetig.
#
# Bewusst einfach: eine Verbindung nach der anderen. Damit ein stummer oder abbrechender Client den
# Server nicht anhaelt oder beendet: SIGPIPE wird ignoriert, das Lesen der Anfrage ist auf 5 s und
# 100 Kopfzeilen begrenzt.
use strict;
use warnings;
use IO::Socket::INET;

$SIG{PIPE} = 'IGNORE';
my $port = $ENV{PORT} || 8080;
my $server = IO::Socket::INET->new(
    LocalAddr => '0.0.0.0', LocalPort => $port, Proto => 'tcp', Listen => 16, ReuseAddr => 1,
) or die "listen $port: $!";

open(my $fh, '<:raw', 'index.html') or die "index.html: $!";
my $body = do { local $/; <$fh> };
close $fh;

$| = 1;
print "procfile-hello lauscht auf $port\n";
while (my $client = $server->accept) {
    $client->autoflush(1);
    my $head = 0;
    # Anfragezeile und Kopfzeilen bis zur Leerzeile lesen (Inhalt egal), hoechstens 5 s.
    my $ok = eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm 5;
        my $n = 0;
        while (defined(my $line = <$client>)) {
            $head = 1 if $n == 0 && $line =~ /^HEAD /;
            last if $line =~ /^\r?\n$/ || ++$n > 100;
        }
        alarm 0;
        1;
    };
    alarm 0;
    if ($ok) {
        print $client "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            . "Content-Length: " . length($body) . "\r\nConnection: close\r\n\r\n" . ($head ? '' : $body);
    }
    close $client;
}
