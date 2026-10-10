#!/usr/bin/perl

# Copyright (c) F5, Inc.
#
# This source code is licensed under the Apache License, Version 2.0 license
# found in the LICENSE file in the root directory of this source tree.

# Tests for ACME client: ML-DSA key type.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::ACME;
use Test::Nginx::DNS;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl_sni/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8980_UDP%%;

    ssl_certificate $acme_certificate;
    ssl_certificate_key $acme_certificate_key;
    ssl_protocols TLSv1.3;

    acme_issuer default {
        uri https://acme.test:%%PORT_9000%%/dir;
        account_key ml-dsa-44;
        ssl_trusted_certificate acme.test.crt;
        state_path %%TESTDIR%%;
        accept_terms_of_service;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  example.test;
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  mldsa65.example.test;

        acme_certificate default key=ml-dsa-65;
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  mldsa87.example.test;

        acme_certificate default key=ml-dsa-87;
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
x509_extensions = v3_req
[ req_distinguished_name ]
[ v3_req ]
subjectAltName = DNS:acme.test
EOF

my $d = $t->testdir();

foreach my $name ('acme.test') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

my $dp = port(8980, udp => 1);
my @dc = (
	{ name => 'acme.test', A => '127.0.0.1' },
	{ match => qr/^(\w+\.)?example.test$/, A => '127.0.0.1' }
);

my $acme = Test::Nginx::ACME->new($t, port(9000), port(9001),
	$t->testdir . '/acme.test.crt',
	$t->testdir . '/acme.test.key',
	http_port => port(8080),
	dns_port => $dp,
	nosleep => 1,
)->has(qw/ml-dsa/);

$t->run_daemon(\&Test::Nginx::DNS::dns_test_daemon, $t, 8980, \@dc, tcp => 1);
$t->waitforfile($t->testdir . '/' . $dp);
port(8980, socket => 1)->close();

$t->run_daemon(\&Test::Nginx::ACME::acme_test_daemon, $t, $acme);
$t->waitforsocket('127.0.0.1:' . $acme->port());

$t->write_file('index.html', 'SUCCESS');
$t->try_run('no ML-DSA')->plan(2);

###############################################################################

$acme->wait_certificate('mldsa65.example.test') or die "no certificate";
$acme->wait_certificate('mldsa87.example.test') or die "no certificate";

SKIP: {
skip 'no ML-DSA in IO::Socket::SSL', 2 unless test_mldsa_sigalg();

like(get('mldsa65.example.test'), qr/SUCCESS/, 'ml-dsa-65');
like(get('mldsa87.example.test'), qr/SUCCESS/, 'ml-dsa-87');

}

###############################################################################

sub test_mldsa_sigalg {
	my $ctx = Net::SSLeay::CTX_new() or return 0;
	# SSL_CTRL_SET_SIGALGS_LIST
	my $ok = Net::SSLeay::CTX_ctrl($ctx, 98, 0, 'mldsa65');
	Net::SSLeay::CTX_free($ctx);
	Net::SSLeay::ERR_clear_error();
	return $ok;
}

sub get {
	my ($host) = @_;

	http_get('/',
		SSL => 1,
		SSL_ca_file => $acme->trusted_ca(),
		SSL_hostname => $host,
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_PEER(),
		SSL_verifycn_name => $host,
	);
}

###############################################################################
