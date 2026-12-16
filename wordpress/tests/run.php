<?php

define( 'ABSPATH', __DIR__ . '/' );

require dirname( __DIR__ ) . '/purple/src/Store.php';
require dirname( __DIR__ ) . '/purple/src/Client.php';

use UsePurple\WordPress\Client;
use UsePurple\WordPress\MemoryStore;

$failures = 0;
$passes   = 0;

function expect( $name, $ok ) {
	global $failures, $passes;
	if ( $ok ) {
		$passes++;
		return;
	}
	$failures++;
	fwrite( STDERR, "FAIL: {$name}\n" );
}

$vectors   = json_decode( file_get_contents( dirname( __DIR__, 2 ) . '/testdata/vectors.json' ), true );
$protected = json_decode( file_get_contents( dirname( __DIR__, 2 ) . '/testdata/protected.json' ), true );
$sig       = $vectors['signature'];

expect( 'device id matches the shared vector', Client::device_id_for( $vectors['device']['product_id'], $vectors['device']['machine_id'] ) === $vectors['device']['expected'] );
expect( 'a good signature verifies', Client::verify_signature( $sig['payload'], $sig['signature'], array( $sig['public_key'] ) ) );
expect( 'a tampered payload fails', ! Client::verify_signature( $sig['tampered_payload'], $sig['signature'], array( $sig['public_key'] ) ) );
expect( 'another key fails', ! Client::verify_signature( $sig['payload'], $sig['signature'], array( $sig['other_public_key'] ) ) );
expect( 'any of several keys works', Client::verify_signature( $sig['payload'], $sig['signature'], array( $sig['other_public_key'], $sig['public_key'] ) ) );
expect( 'the payload decodes to the license', Client::decode_payload( $sig['payload'] ) == $vectors['license'] );
expect( 'protected content opens', Client::open_sealed( $protected['device_secret'], $protected['instance_id'], $protected['sealed'] ) === $protected['plaintext'] );
expect( 'protected content is bound to its instance', null === Client::open_sealed( $protected['device_secret'], 'another', $protected['sealed'] ) );

class FakeApi {
	public $replies  = array();
	public $requests = array();

	public function __invoke( $url, array $body, $timeout ) {
		$path             = (string) parse_url( $url, PHP_URL_PATH );
		$this->requests[] = array( $path, $body );
		if ( ! isset( $this->replies[ $path ] ) ) {
			return null;
		}
		$reply = $this->replies[ $path ];
		return is_callable( $reply ) ? $reply( $body ) : $reply;
	}

	public function last( $path ) {
		foreach ( array_reverse( $this->requests ) as $r ) {
			if ( $r[0] === $path ) {
				return $r[1];
			}
		}
		return null;
	}
}

$clock = strtotime( '2026-12-02T12:00:00Z' );
$now   = function () use ( &$clock ) {
	return $clock;
};

function client( $store, $api, $now, $machine = 'ABC-123', $keys = null, $extra = array() ) {
	global $sig;
	return new Client(
		array_merge(
			array(
				'product_id'    => 'prod_test',
				'public_keys'   => $keys ? $keys : array( $sig['public_key'] ),
				'app_version'   => '1.2.0',
				'machine_id'    => $machine,
				'instance_name' => 'example.com',
				'api_base'      => 'https://api.example.test/v1/',
			),
			$extra
		),
		$store,
		$api,
		$now
	);
}

$block = array(
	'payload'   => $sig['payload'],
	'signature' => $sig['signature'],
);

$store = new MemoryStore();
$api   = new FakeApi();
$c     = client( $store, $api, $now );

$state = $c->status();
expect( 'no key reads no_license', ! $state['valid'] && 'no_license' === $state['reason'] );

$api->replies['/v1/licenses/activate'] = array(
	'status' => 200,
	'json'   => array(
		'activated' => true,
		'instance'  => array( 'id' => 'inst-1' ),
		'purple'    => $block,
	),
);
$state = $c->activate( '  PRPL-TEST  ' );
expect( 'activation is valid', $state['valid'] && null === $state['reason'] && ! $state['offline'] );
$sent = $api->last( '/v1/licenses/activate' );
expect( 'activation sends the trimmed key', 'PRPL-TEST' === $sent['license_key'] );
expect( 'activation sends the device fingerprint', $vectors['device']['expected'] === $sent['fingerprint'] );
expect( 'activation sends the site as its name', 'example.com' === $sent['instance_name'] );
expect( 'activation sends a device secret', 43 === strlen( $sent['device_secret'] ) );
expect( 'the api base is cleaned', 'https://api.example.test' === $c->api_base() );

$state = $c->status();
expect( 'the saved reply works offline', $state['valid'] && $state['offline'] );

$later = new MemoryStore();
$later->write( $store->read() );
$clock = strtotime( '2026-12-16T12:00:00Z' );
$state = client( $later, $api, $now )->status();
expect( 'past valid_until offline is offline_too_long', ! $state['valid'] && 'offline_too_long' === $state['reason'] );

$clock = strtotime( '2026-11-29T12:00:00Z' );
$state = $c->status();
expect( 'a clock turned back is clock_changed', ! $state['valid'] && 'clock_changed' === $state['reason'] );

$clock = strtotime( '2026-12-03T12:00:00Z' );
$moved = client( $store, $api, $now, 'another-site' );
$state = $moved->status();
expect( 'a moved site is wrong_device', ! $state['valid'] && 'wrong_device' === $state['reason'] );

$state = $c->check();
expect( 'an unreachable check uses the saved reply', $state['valid'] && $state['offline'] );
$sent = $api->last( '/v1/licenses/validate' );
expect( 'a check is not a launch', 'false' === $sent['count_launch'] && 'inst-1' === $sent['instance_id'] );

$api->replies['/v1/licenses/validate'] = array(
	'status' => 200,
	'json'   => array( 'purple' => $block ),
);
$state = $c->check();
expect( 'an online check is valid', $state['valid'] && ! $state['offline'] );

$api->replies['/v1/licenses/activate'] = array(
	'status' => 404,
	'json'   => array(
		'activated'  => false,
		'error'      => 'This license key does not exist.',
		'error_code' => 'key_not_found',
	),
);
$state = $c->activate( 'PRPL-WRONG' );
expect( 'a wrong key is refused with purple message', ! $state['valid'] && 'no_license' === $state['reason'] && 'This license key does not exist.' === $state['message'] );
$state = $c->status();
expect( 'a wrong key keeps the working one', $state['valid'] && 'PRPL-TEST' === $state['license_key'] );

$api->replies['/v1/licenses/validate'] = array(
	'status' => 404,
	'json'   => array(
		'error'      => 'This instance does not exist.',
		'error_code' => 'instance_not_found',
	),
);
$state = $c->check();
expect( 'a removed activation is not_activated', ! $state['valid'] && 'not_activated' === $state['reason'] );
$saved = $c->load();
expect( 'a removed activation clears the instance', null === $saved['instance_id'] && null === $saved['payload'] );

$clean = client( new MemoryStore(), $api, $now, 'ABC-123', array( $vectors['features']['public_key'] ) );
$api->replies['/v1/licenses/activate'] = array(
	'status' => 200,
	'json'   => array(
		'activated' => true,
		'instance'  => array( 'id' => 'inst-1' ),
		'purple'    => array(
			'payload'   => $vectors['features']['payload'],
			'signature' => $vectors['features']['signature'],
		),
	),
);
$clean->activate( 'PRPL-FEAT' );
foreach ( $vectors['features']['has'] as $code ) {
	expect( "has feature {$code}", $clean->has_feature( $code ) );
}
foreach ( $vectors['features']['has_not'] as $code ) {
	expect( "lacks feature {$code}", ! $clean->has_feature( $code ) );
}
expect( 'a single-app key has no bundle', null === $clean->bundle() );

$nv      = $vectors['nonce'];
$pair    = sodium_crypto_sign_keypair();
$own_key = base64_encode( sodium_crypto_sign_publickey( $pair ) );
$own     = client( new MemoryStore(), $api, $now, 'ABC-123', array( $vectors['features']['public_key'], $nv['public_key'], $own_key ) );
$own->activate( 'PRPL-FEAT' );
expect( 'the nonce vector is signed', Client::verify_signature( $nv['payload'], $nv['signature'], array( $nv['public_key'] ) ) );
$api->replies['/v1/licenses/validate'] = function ( $body ) use ( $nv, $pair ) {
	$license          = $nv['license'];
	$license['nonce'] = $body['nonce'];
	$payload          = Client::b64url( json_encode( $license ) );
	return array(
		'status' => 200,
		'json'   => array(
			'valid'  => true,
			'purple' => array(
				'payload'   => $payload,
				'signature' => Client::b64url( sodium_crypto_sign_detached( $payload, sodium_crypto_sign_secretkey( $pair ) ) ),
			),
		),
	);
};
expect( 'check_feature allows a feature purple signs for this request', $own->check_feature( $nv['feature'] ) );
$asked = $api->last( '/v1/licenses/validate' );
expect( 'check_feature sends the feature, a nonce and no launch', $nv['missing_feature'] !== $asked['feature'] && $nv['feature'] === $asked['feature'] && 24 === strlen( $asked['nonce'] ) && 'false' === $asked['count_launch'] );
expect( 'check_feature refuses a feature the license lacks', ! $own->check_feature( $nv['missing_feature'] ) );
$api->replies['/v1/licenses/validate'] = array(
	'status' => 200,
	'json'   => array(
		'valid'  => true,
		'purple' => array(
			'payload'   => $nv['payload'],
			'signature' => $nv['signature'],
		),
	),
);
expect( 'a reply with another nonce never counts', ! $own->check_feature( $nv['feature'] ) );
unset( $api->replies['/v1/licenses/validate'] );
expect( 'offline, the saved reply decides', $own->check_feature( $nv['feature'] ) && ! $own->check_feature( $nv['missing_feature'] ) );
expect( 'verify checks the saved reply and the feature', $own->verify() && $own->verify( $nv['feature'] ) && ! $own->verify( $nv['missing_feature'] ) );
expect( 'checkpoints need a valid license and their feature', $own->checkpoint( 'save' ) && $own->checkpoint( 'render', $nv['feature'] ) && ! $own->checkpoint( 'render', $nv['missing_feature'] ) && ! $own->checkpoint( '' ) );
foreach ( $vectors['checkpoints']['cases'] as $cp ) {
	expect( "checkpoint {$cp['version']} {$cp['name']} matches the shared vector", Client::is_strict_checkpoint( $vectors['checkpoints']['productId'], $cp['version'], $cp['seed'], $cp['name'] ) === $cp['strict'] );
}
expect( 'no debugger is attached to the tests', ! Client::debugger_attached() );
$api->replies['/v1/licenses/validate'] = array(
	'status' => 404,
	'json'   => array(
		'valid'      => false,
		'error'      => 'Key not found.',
		'error_code' => 'not_found',
	),
);
expect( 'a removed key fails check_feature and verify', ! $own->check_feature( $nv['feature'] ) && ! $own->verify() );
unset( $api->replies['/v1/licenses/validate'] );

$bundled = client( new MemoryStore(), $api, $now, 'ABC-123', array( $vectors['bundle']['public_key'] ) );
$api->replies['/v1/licenses/activate'] = array(
	'status' => 200,
	'json'   => array(
		'activated' => true,
		'instance'  => array( 'id' => 'inst-1' ),
		'purple'    => array(
			'payload'   => $vectors['bundle']['payload'],
			'signature' => $vectors['bundle']['signature'],
		),
	),
);
$state  = $bundled->activate( 'PRPL-BNDL' );
$bundle = $bundled->bundle();
expect( 'a bundle key is valid in its app', $state['valid'] );
expect( 'a bundle key names its bundle', is_array( $bundle ) && $vectors['bundle']['id'] === $bundle['id'] && $vectors['bundle']['name'] === $bundle['name'] && $vectors['bundle']['tier_id'] === $bundle['tier_id'] && $vectors['bundle']['tier'] === $bundle['tier'] );
expect( 'a bundle key carries the app tier', 'Pro' === $state['license']['tier'] );

$api->replies['/v1/licenses/deactivate'] = array(
	'status' => 200,
	'json'   => array( 'deactivated' => true ),
);
$result = $clean->deactivate();
$state  = $clean->status();
expect( 'deactivate forgets the key', $result['ok'] && 'no_license' === $state['reason'] );

$forged = client( new MemoryStore(), $api, $now, 'ABC-123', array( $sig['other_public_key'] ) );
$api->replies['/v1/licenses/activate'] = array(
	'status' => 200,
	'json'   => array(
		'activated' => true,
		'instance'  => array( 'id' => 'inst-1' ),
		'purple'    => $block,
	),
);
$state = $forged->activate( 'PRPL-TEST' );
expect( 'a reply signed by another key is refused', ! $state['valid'] && 'bad_signature' === $state['reason'] );

$managed_store = new MemoryStore();
$managed       = client( $managed_store, $api, $now, 'ABC-123', null, array( 'managed_key' => 'PRPL-MANAGED' ) );
$state         = $managed->check();
expect( 'a key from wp-config activates on its own', $state['valid'] && 'PRPL-MANAGED' === $api->last( '/v1/licenses/activate' )['license_key'] );

$api->replies['/v1/updates'] = array(
	'status' => 200,
	'json'   => array(
		'update_available' => true,
		'channel'          => 'stable',
		'beta_allowed'     => true,
		'latest'           => array(
			'version'     => '1.3.0',
			'channel'     => 'stable',
			'released_at' => '2026-12-01T00:00:00Z',
			'notes'       => '- Faster',
			'notes_html'  => '<ul><li>Faster</li></ul>',
			'install'     => 'in_app',
			'page_url'    => null,
			'critical'    => false,
			'file'        => array(
				'url'      => 'https://api.example.test/v1/updates/download/rf_1.-.1.x',
				'filename' => 'my-plugin.zip',
				'size'     => 1234,
				'sha256'   => 'ABCDEF',
				'min_os'   => '6.2',
			),
		),
		'blocked'          => null,
	),
);
$check = $c->check_for_updates( array( 'os_version' => '6.7.1' ) );
$sent  = $api->last( '/v1/updates' );
expect( 'the update check names wordpress', 'wordpress' === $sent['platform'] && 'any' === $sent['arch'] && '6.7.1' === $sent['os_version'] && '1.2.0' === $sent['version'] );
expect( 'the update check sends the key in the body', 'PRPL-TEST' === $sent['license_key'] );
expect( 'an update is found', $check['available'] && '1.3.0' === $check['update']['version'] && 'abcdef' === $check['update']['file']['sha256'] && '6.2' === $check['update']['file']['min_os'] );
expect( 'beta_allowed is saved', true === $c->load()['beta_allowed'] );

foreach ( $vectors['versions']['cases'] as $case ) {
	expect( "{$case['a']} compared with {$case['b']}", $case['result'] === Client::compare_versions( $case['a'], $case['b'] ) );
}
foreach ( array( '1.2.0', '1.2', 'v1.2.0', '1.1.9', '1.2.0-beta.1' ) as $same_or_older ) {
	$reply                              = $api->replies['/v1/updates'];
	$reply['json']['latest']['version'] = $same_or_older;
	$reply['json']['blocked']           = array(
		'version' => $same_or_older,
		'reason'  => 'expired',
		'message' => 'Renew to get it.',
	);
	$api->replies['/v1/updates'] = $reply;
	$stale                       = $c->check_for_updates();
	expect( "version {$same_or_older} isn't offered to version 1.2.0", ! $stale['available'] && null === $stale['update'] && null === $stale['blocked'] );
}
$reply                              = $api->replies['/v1/updates'];
$reply['json']['latest']['version'] = '1.3.0';
$reply['json']['blocked']           = null;
$api->replies['/v1/updates']        = $reply;

$c->set_beta( true );
$c->check_for_updates();
expect( 'the beta switch asks for beta', 'beta' === $api->last( '/v1/updates' )['channel'] );

$api->replies['/v1/updates'] = array(
	'status' => 401,
	'json'   => array(
		'error'            => 'Send a valid license_key to check for updates.',
		'update_available' => false,
	),
);
$check = $c->check_for_updates();
expect( 'licensed-only updates ask for a license', ! $check['available'] && $check['needs_license'] );

$threw = false;
try {
	client( new MemoryStore(), $api, $now, 'ABC-123', array( 'not-a-key' ) );
} catch ( InvalidArgumentException $e ) {
	$threw = true;
}
expect( 'a bad public key is refused', $threw );

echo "{$passes} passed, {$failures} failed\n";
exit( $failures ? 1 : 0 );
