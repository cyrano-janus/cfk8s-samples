#!/usr/bin/perl
# Kleinster HTTP-Server fuer procfile-hello: liefert index.html auf jede Anfrage.
# Perl statt python3, weil der Standard-Stack cflinuxfs5 (Ubuntu 24.04) kein python3 mitbringt,
# wohl aber perl (gemessen 2026-12-20). Nur Kernmodule; kein Sprach-Buildpack noetig.
use strict;
use warnings;
use IO::Socket::INET;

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
    # Anfragezeile und Kopfzeilen bis zur Leerzeile lesen (Inhalt egal), dann antworten.
    while (defined(my $line = <$client>)) {
        last if $line =~ /^\r?\n$/;
    }
    print $client "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
        . "Content-Length: " . length($body) . "\r\nConnection: close\r\n\r\n" . $body;
    close $client;
}
