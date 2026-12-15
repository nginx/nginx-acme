#!/usr/bin/perl

# Copyright (c) F5, Inc.
#
# This source code is licensed under the Apache License, Version 2.0 license
# found in the LICENSE file in the root directory of this source tree.

# Tests for ACME client: ML-DSA account keys.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::ACME;
use Test::Nginx::DNS;

use MIME::Base64 qw/ decode_base64 /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8980_UDP%%;

    acme_issuer mldsa44 {
        uri https://acme.test:%%PORT_9000%%/dir;
        account_key mldsa:44;
        ssl_trusted_certificate acme.test.crt;
        state_path %%TESTDIR%%/mldsa44;
        accept_terms_of_service;
    }

    acme_issuer mldsa65 {
        uri https://acme.test:%%PORT_9000%%/dir;
        account_key mldsa:65;
        ssl_trusted_certificate acme.test.crt;
        state_path %%TESTDIR%%/mldsa65;
        accept_terms_of_service;
    }

    acme_issuer mldsa87 {
        uri https://acme.test:%%PORT_9000%%/dir;
        account_key mldsa:87;
        ssl_trusted_certificate acme.test.crt;
        state_path %%TESTDIR%%/mldsa87;
        accept_terms_of_service;
    }

    acme_issuer file {
        uri https://acme.test:%%PORT_9000%%/dir;
        account_key %%TESTDIR%%/account.key;
        ssl_trusted_certificate acme.test.crt;
        state_path %%TESTDIR%%/file;
        accept_terms_of_service;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  mldsa44.example.test;

        acme_certificate mldsa44;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  mldsa65.example.test;

        acme_certificate mldsa65;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  mldsa87.example.test;

        acme_certificate mldsa87;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  file.example.test;

        acme_certificate file;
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

system("openssl genpkey -algorithm ML-DSA-65 -out $d/account.key "
	. ">>$d/openssl.out 2>&1") == 0
	or plan(skip_all => 'no ML-DSA support in openssl');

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

$t->try_run('no ML-DSA account key support')->plan(7);

###############################################################################

ok(wait_certificate('mldsa44'), 'ML-DSA-44 certificate');
ok(wait_certificate('mldsa65'), 'ML-DSA-65 certificate');
ok(wait_certificate('mldsa87'), 'ML-DSA-87 certificate');
ok(wait_certificate('file'), 'ML-DSA key file certificate');

# id-ml-dsa-44, id-ml-dsa-65 and id-ml-dsa-87

is(key_alg($t->read_file('mldsa44/account.key')),
	'2.16.840.1.101.3.4.3.17', 'ML-DSA-44 account key');
is(key_alg($t->read_file('mldsa65/account.key')),
	'2.16.840.1.101.3.4.3.18', 'ML-DSA-65 account key');
is(key_alg($t->read_file('mldsa87/account.key')),
	'2.16.840.1.101.3.4.3.19', 'ML-DSA-87 account key');

###############################################################################

sub wait_certificate {
	my ($name) = @_;

	$acme->{state} = "$d/$name";
	return $acme->wait_certificate("$name.example.test");
}

sub key_alg {
	my ($pem) = @_;

	$pem =~ /^-----BEGIN PRIVATE KEY-----\n(.*?)^-----END/ms or return;

	# PKCS#8 PrivateKeyInfo with one of the NIST signature algorithm OIDs

	decode_base64($1) =~ /\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03(.)/s
		or return;

	return '2.16.840.1.101.3.4.3.' . ord($1);
}

###############################################################################
