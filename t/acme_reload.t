#!/usr/bin/perl

# Copyright (c) F5, Inc.
#
# This source code is licensed under the Apache License, Version 2.0 license
# found in the LICENSE file in the root directory of this source tree.

# Tests for ACME client: loading, unloading and state recovery.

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

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx-acme.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8980_UDP%%;

    acme_issuer default {
        uri https://acme.test:%%PORT_9000%%/dir;
        ssl_trusted_certificate acme.test.crt;
        state_path %%TESTDIR%%;
        accept_terms_of_service;
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        server_name  example.test;

        acme_certificate default;

        ssl_certificate $acme_certificate;
        ssl_certificate_key $acme_certificate_key;
    }
}

EOF

# Minimal config without acme configuration and the module.

my $globals = $t->test_globals();
$globals =~ s/\bload_module\s+[^;]*(?:libnginx_acme|_acme_module)\.[^;]*;//;

$t->write_file_expand('nginx-initial.conf', <<EOF);

$globals

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8980_UDP%%;

    server {
        listen       127.0.0.1:8080;
        server_name  example.test;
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
	{ name => 'example.test', A => '127.0.0.1' }
);

my $acme = Test::Nginx::ACME->new($t, port(9000), port(9001),
	$t->testdir . '/acme.test.crt',
	$t->testdir . '/acme.test.key',
	http_port => port(8080),
	dns_port => $dp,
	nosleep => 1,
);

$t->run_daemon(\&Test::Nginx::DNS::dns_test_daemon, $t, 8980, \@dc, tcp => 1);
$t->waitforfile($t->testdir . '/' . $dp);
port(8980, socket => 1)->close();

$t->run_daemon(\&Test::Nginx::ACME::acme_test_daemon, $t, $acme);
$t->waitforsocket('127.0.0.1:' . $acme->port());

# Certificate request may fail on these platforms after loading the module
# because of a connection acceptance race with old worker processes.
my $initial = ($^O eq 'darwin' or $^O eq 'solaris') ? 'acme' : 'initial';

$t->write_file('nginx.conf', $t->read_file("nginx-$initial.conf"));
$t->write_file('index.html', 'SUCCESS');
$t->plan(9)->run();

###############################################################################

my $reloads = 0;

SKIP: {
skip 'see nginx-acme#257', 1 if $initial eq 'acme';

$t->write_file('nginx.conf', $t->read_file('nginx-acme.conf'));
ok(reload($t), 'enable module - 1');

}

my ($cert) = $acme->wait_certificate('example.test') or die "no certificate";

like(get('example.test'), qr/SUCCESS/, 'request - 1');

# Rename the cache files. On reload, certificate will be restored from the zone
# and account key from the previous cycle.

rename("$d/account.key", "$d/account.key_moved");
# requires noreuse zone inheritance
rename($cert, $cert . '_moved') if $t->has_version('1.27.3');

ok(reload($t), 'reload');
ok(!-f "$d/account.key", 'account key reused');

like(get('example.test'), qr/SUCCESS/, 'request - 2');

# Disable the module.
# Static builds can't actually unload the module. However, this doesn't affect
# the test result.

$t->write_file('nginx.conf', $t->read_file('nginx-initial.conf'));
ok(reload($t), 'disable module');

is(get('example.test'), undef, 'no ssl listener');

# Enable (and load) the module again. The data will be restored from the cache
# directory.

rename("$d/account.key_moved", "$d/account.key");
rename($cert . '_moved', $cert) if $t->has_version('1.27.3');

$t->write_file('nginx.conf', $t->read_file('nginx-acme.conf'));
ok(reload($t), 'enable module - 2');

like(get('example.test'), qr/SUCCESS/, 'request - 3');

###############################################################################

sub get {
	my ($host) = @_;

	http_get('/',
		SSL => 1,
		SSL_ca_file => $acme->trusted_ca(),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_PEER(),
		SSL_verifycn_name => $host,
	);
}

sub reload {
	my ($t) = @_;

	$t->reload();

	$reloads += 1;

	for (1 .. 30) {
		my @count = $t->read_file('error.log') =~
			/worker process \d+ exited with code/g;
		return 1 if @count == $reloads;
		select undef, undef, undef, 0.2;
	}
}

###############################################################################
