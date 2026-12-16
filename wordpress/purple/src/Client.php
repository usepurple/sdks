<?php

namespace UsePurple\WordPress;

defined( 'ABSPATH' ) || exit;

final class Client {
	const VERSION     = '1.3.0';
	const DEFAULT_API = 'https://api.usepurple.dev';
	const DAY         = 86400;
	const UNREACHABLE = "Couldn't reach the license server. Check this site's internet connection and try again.";

	private static $kept_refusals = array( 'disabled', 'expired', 'wrong_version', 'no_launches', 'tampered', 'vm_limit' );

	private $product_id;
	private $public_keys;
	private $app_version;
	private $api_base;
	private $instance_name;
	private $machine_id;
	private $timeout;
	private $managed_key;
	private $store;
	private $http;
	private $now;
	private $device = null;
	private $extra = array();
	private $anti_debug = false;

	public function __construct( array $options, Store $store, callable $http, $now = null ) {
		foreach ( array( 'product_id', 'public_keys', 'app_version', 'machine_id' ) as $required ) {
			if ( empty( $options[ $required ] ) ) {
				throw new \InvalidArgumentException( "purple: {$required} is required." );
			}
		}
		foreach ( (array) $options['public_keys'] as $key ) {
			if ( strlen( self::b64( (string) $key ) ) !== 32 ) {
				throw new \InvalidArgumentException( "purple: a public key isn't a purple signing key. Copy it again from Settings, Developers, Signing keys." );
			}
		}
		$base                = isset( $options['api_base'] ) && $options['api_base'] ? (string) $options['api_base'] : self::DEFAULT_API;
		$this->product_id    = (string) $options['product_id'];
		$this->public_keys   = array_values( (array) $options['public_keys'] );
		$this->app_version   = (string) $options['app_version'];
		$this->api_base      = rtrim( preg_replace( '#/v1/?$#', '', rtrim( $base, '/' ) ), '/' );
		$this->instance_name = isset( $options['instance_name'] ) ? (string) $options['instance_name'] : (string) $options['machine_id'];
		$this->machine_id    = (string) $options['machine_id'];
		$this->timeout       = isset( $options['timeout'] ) ? max( 1, (int) $options['timeout'] ) : 10;
		$this->managed_key   = isset( $options['managed_key'] ) && is_string( $options['managed_key'] ) ? trim( $options['managed_key'] ) : '';
		$this->anti_debug    = ! empty( $options['anti_debug'] );
		$this->store         = $store;
		$this->http          = $http;
		$this->now           = is_callable( $now ) ? $now : function () {
			return time();
		};
	}

	public function api_base() {
		return $this->api_base;
	}

	public function product_id() {
		return $this->product_id;
	}

	public static function device_id_for( $product_id, $machine_id ) {
		return hash( 'sha256', 'purple-device-v1:' . $product_id . ':' . strtolower( trim( $machine_id ) ) );
	}

	public function device_id() {
		if ( null === $this->device ) {
			$this->device = self::device_id_for( $this->product_id, $this->machine_id );
		}
		return $this->device;
	}

	public static function b64( $text ) {
		$text = strtr( trim( $text ), '-_', '+/' );
		$pad  = strlen( $text ) % 4;
		if ( $pad ) {
			$text .= str_repeat( '=', 4 - $pad );
		}
		$out = base64_decode( $text, true );
		return false === $out ? '' : $out;
	}

	public static function b64url( $bytes ) {
		return rtrim( strtr( base64_encode( $bytes ), '+/', '-_' ), '=' );
	}

	public static function verify_signature( $payload, $signature, array $public_keys ) {
		self::load_sodium();
		$sig = self::b64( (string) $signature );
		if ( strlen( $sig ) !== 64 || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return false;
		}
		foreach ( $public_keys as $key ) {
			$raw = self::b64( (string) $key );
			if ( strlen( $raw ) !== 32 ) {
				continue;
			}
			try {
				if ( sodium_crypto_sign_verify_detached( $sig, (string) $payload, $raw ) ) {
					return true;
				}
			} catch ( \Throwable $e ) {
				continue;
			}
		}
		return false;
	}

	public static function decode_payload( $payload ) {
		$json = json_decode( self::b64( (string) $payload ), true );
		return is_array( $json ) ? $json : null;
	}

	public static function open_sealed( $secret, $instance_id, array $sealed ) {
		self::load_sodium();
		$key   = self::b64( (string) $secret );
		$nonce = self::b64( isset( $sealed['nonce'] ) ? (string) $sealed['nonce'] : '' );
		$data  = self::b64( isset( $sealed['data'] ) ? (string) $sealed['data'] : '' );
		if ( ! isset( $sealed['alg'] ) || 'chacha20-poly1305' !== $sealed['alg'] || strlen( $key ) !== 32 || strlen( $nonce ) !== 12 || strlen( $data ) < 16 ) {
			return null;
		}
		if ( ! function_exists( 'sodium_crypto_aead_chacha20poly1305_ietf_decrypt' ) ) {
			return null;
		}
		try {
			$plain = sodium_crypto_aead_chacha20poly1305_ietf_decrypt( $data, (string) $instance_id, $nonce, $key );
		} catch ( \Throwable $e ) {
			return null;
		}
		return false === $plain ? null : $plain;
	}

	private static function load_sodium() {
		if ( function_exists( 'sodium_crypto_sign_verify_detached' ) || ! defined( 'ABSPATH' ) || ! defined( 'WPINC' ) ) {
			return;
		}
		$compat = ABSPATH . WPINC . '/sodium_compat/autoload.php';
		if ( file_exists( $compat ) ) {
			require_once $compat;
		}
	}

	private static function reason_for( $code, $fallback ) {
		switch ( $code ) {
			case 'key_not_found':
				return 'no_license';
			case 'instance_not_found':
				return 'not_activated';
			case 'disabled':
			case 'expired':
			case 'wrong_version':
			case 'no_launches':
			case 'activation_limit':
			case 'no_seats':
			case 'tampered':
			case 'vm_limit':
				return $code;
			default:
				return $fallback;
		}
	}

	private static function empty_state() {
		return array(
			'v'            => 1,
			'trial'        => false,
			'license_key'  => null,
			'instance_id'  => null,
			'payload'      => null,
			'signature'    => null,
			'latest_seen'  => null,
			'beta'         => false,
			'beta_allowed' => null,
			'checked_at'   => null,
		);
	}

	public function load() {
		$saved = $this->store->read();
		if ( ! is_array( $saved ) || ! isset( $saved['v'] ) || 1 !== (int) $saved['v'] ) {
			return self::empty_state();
		}
		return array_merge( self::empty_state(), $saved );
	}

	private function save( array $state ) {
		$this->store->write( $state );
	}

	private function now() {
		return (int) call_user_func( $this->now );
	}

	private static function iso( $time ) {
		return gmdate( 'Y-m-d\TH:i:s\Z', $time );
	}

	private static function time_of( $iso ) {
		if ( ! is_string( $iso ) || '' === $iso ) {
			return null;
		}
		$t = strtotime( $iso );
		return false === $t ? null : $t;
	}

	private function state( array $saved, $valid, $reason, $license = null, $offline = true, $message = null, $extra = array() ) {
		$until = is_array( $license ) && isset( $license['valid_until'] ) ? self::time_of( $license['valid_until'] ) : null;
		return array_merge(
			array(
				'valid'            => (bool) $valid,
				'reason'           => $reason,
				'message'          => $message,
				'offline'          => (bool) $offline,
				'license'          => $license,
				'valid_until'      => $until,
				'license_key'      => $saved['license_key'],
				'registration_url' => null,
				'error_code'       => null,
			),
			$extra
		);
	}

	private function device_secret( array &$saved ) {
		if ( empty( $saved['device_secret'] ) ) {
			$stored = $this->load();
			if ( ! empty( $stored['device_secret'] ) ) {
				$saved['device_secret'] = $stored['device_secret'];
			} else {
				$saved['device_secret']  = self::b64url( random_bytes( 32 ) );
				$stored['device_secret'] = $saved['device_secret'];
				$this->save( $stored );
			}
		}
		return $saved['device_secret'];
	}

	private function post( $path, array $body ) {
		return call_user_func( $this->http, $this->api_base . $path, $body, $this->timeout );
	}

	private function call( $kind, array &$saved ) {
		$body = array(
			'license_key' => (string) $saved['license_key'],
			'product_id'  => $this->product_id,
			'app_version' => $this->app_version,
		);
		if ( 'activate' === $kind ) {
			$body['instance_name'] = $this->instance_name;
			$body['fingerprint']   = $this->device_id();
		} else {
			$body['instance_id'] = (string) $saved['instance_id'];
		}
		if ( 'validate' === $kind ) {
			$body['count_launch'] = 'false';
		}
		if ( 'deactivate' !== $kind ) {
			$body['device_secret'] = $this->device_secret( $saved );
			$body                  = array_merge( $body, $this->extra );
		}
		$reply = $this->post( '/v1/licenses/' . $kind, $body );
		return is_array( $reply ) && isset( $reply['status'], $reply['json'] ) && is_array( $reply['json'] ) ? $reply : null;
	}

	private static function block( array $json ) {
		$b = isset( $json['purple'] ) && is_array( $json['purple'] ) ? $json['purple'] : array();
		return ! empty( $b['payload'] ) && ! empty( $b['signature'] ) && is_string( $b['payload'] ) && is_string( $b['signature'] ) ? $b : null;
	}

	private static function text( array $json, $key ) {
		return isset( $json[ $key ] ) && is_string( $json[ $key ] ) ? $json[ $key ] : null;
	}

	public function status() {
		$saved = $this->load();
		if ( ! $saved['license_key'] && ! ( $saved['trial'] && $saved['payload'] ) ) {
			return $this->state( $saved, false, 'no_license' );
		}
		if ( ! $saved['payload'] || ! $saved['signature'] || ! $saved['instance_id'] ) {
			return $this->state( $saved, false, 'not_activated' );
		}
		return $this->judge( $saved, $saved['payload'], $saved['signature'], true );
	}

	private function judge( array $saved, $payload, $signature, $offline, $message = null ) {
		if ( ! self::verify_signature( $payload, $signature, $this->public_keys ) ) {
			return $this->state( $saved, false, 'bad_signature', null, $offline, $message );
		}
		$license = self::decode_payload( $payload );
		if ( ! $license ) {
			return $this->state( $saved, false, 'bad_signature', null, $offline, $message );
		}
		$out = function ( $valid, $reason ) use ( $saved, $license, $offline, $message ) {
			return $this->state( $saved, $valid, $reason, $license, $offline, $message );
		};
		$status = isset( $license['status'] ) ? $license['status'] : null;
		if ( ! isset( $license['product_id'] ) || $license['product_id'] !== $this->product_id ) {
			return $out( false, 'wrong_product' );
		}
		if ( 'disabled' === $status ) {
			return $out( false, 'disabled' );
		}
		if ( empty( $license['valid'] ) ) {
			$code = isset( $license['error_code'] ) ? $license['error_code'] : null;
			return $out( false, self::reason_for( $code, 'expired' === $status ? 'expired' : 'server' ) );
		}
		if ( empty( $license['instance_id'] ) || $license['instance_id'] !== $saved['instance_id'] ) {
			return $out( false, 'not_activated' );
		}
		if ( ! empty( $license['device'] ) && $license['device'] !== $this->device_id() ) {
			return $out( false, 'wrong_device' );
		}
		$now    = $this->now();
		$latest = max( (int) self::time_of( $saved['latest_seen'] ), (int) self::time_of( isset( $license['checked_at'] ) ? $license['checked_at'] : null ) );
		if ( $offline && $now < $latest - self::DAY ) {
			return $out( false, 'clock_changed' );
		}
		if ( $now > $latest ) {
			$current                = $this->load();
			$current['latest_seen'] = self::iso( $now );
			$this->save( $current );
		}
		$until = isset( $license['valid_until'] ) ? self::time_of( $license['valid_until'] ) : null;
		if ( $offline && ( ! $until || $now > $until ) ) {
			return $out( false, isset( $license['launch_limit'] ) && null !== $license['launch_limit'] ? 'not_activated' : 'offline_too_long' );
		}
		return $out( true, null );
	}

	public function activate( $license_key ) {
		$key   = trim( (string) $license_key );
		$saved = $this->load();
		$prev  = $saved;
		if ( '' === $key ) {
			return $this->state( array( 'license_key' => null ), false, 'no_license', null, false, 'Enter a license key.' );
		}
		$saved['license_key'] = $key;
		$reply                = $this->call( 'activate', $saved );
		if ( null === $reply ) {
			return $this->state( $saved, false, 'server', null, true, self::UNREACHABLE );
		}
		$json         = $reply['json'];
		$block        = self::block( $json );
		$message      = self::text( $json, 'error' );
		$registration = isset( $json['registration']['url'] ) && is_string( $json['registration']['url'] ) ? $json['registration']['url'] : null;
		$code         = self::text( $json, 'error_code' );
		if ( true !== ( isset( $json['activated'] ) ? $json['activated'] : null ) || ! $block ) {
			if ( $prev['license_key'] && $prev['payload'] ) {
				$this->save( $prev );
			}
			$license = $block ? self::decode_payload( $block['payload'] ) : null;
			$status  = is_array( $license ) && isset( $license['status'] ) ? $license['status'] : null;
			$reason  = self::reason_for( $code, 404 === (int) $reply['status'] ? 'no_license' : ( 'expired' === $status ? 'expired' : ( 'disabled' === $status ? 'disabled' : 'server' ) ) );
			return $this->state(
				$saved,
				false,
				$reason,
				$license,
				false,
				$message,
				array(
					'registration_url' => $registration,
					'error_code'       => $code,
					'valid_until'      => null,
				)
			);
		}
		$license              = self::decode_payload( $block['payload'] );
		$instance             = isset( $json['instance']['id'] ) && is_string( $json['instance']['id'] ) ? $json['instance']['id'] : ( isset( $license['instance_id'] ) ? $license['instance_id'] : null );
		$saved['instance_id'] = $instance;
		$saved['trial']       = false;
		$saved['payload']     = $block['payload'];
		$saved['signature']   = $block['signature'];
		$saved['checked_at']  = self::iso( $this->now() );
		$this->save( $saved );
		return $this->judge( $saved, $block['payload'], $block['signature'], false, $message );
	}

	public function start_trial() {
		$saved = $this->load();
		if ( $saved['license_key'] ) {
			return $this->check();
		}
		$reply = $this->post(
			'/v1/trials/start',
			array(
				'product_id'    => $this->product_id,
				'fingerprint'   => $this->device_id(),
				'instance_name' => $this->instance_name,
				'app_version'   => $this->app_version,
			) + array_intersect_key( $this->extra, array_flip( array( 'nonce', 'feature' ) ) )
		);
		if ( ! is_array( $reply ) || ! isset( $reply['json'] ) || ! is_array( $reply['json'] ) ) {
			return $saved['trial'] ? $this->status() : $this->state( $saved, false, 'server', null, true, self::UNREACHABLE );
		}
		$json    = $reply['json'];
		$block   = self::block( $json );
		$message = self::text( $json, 'error' );
		if ( ! $block ) {
			if ( (int) $reply['status'] >= 500 && $saved['trial'] ) {
				return $this->status();
			}
			return $this->state( $saved, false, self::reason_for( self::text( $json, 'error_code' ), 'server' ), null, false, $message );
		}
		$license              = self::decode_payload( $block['payload'] );
		$trial                = $saved;
		$trial['trial']       = true;
		$trial['license_key'] = null;
		$trial['instance_id'] = is_array( $license ) && isset( $license['instance_id'] ) ? $license['instance_id'] : null;
		$trial['payload']     = $block['payload'];
		$trial['signature']   = $block['signature'];
		$trial['checked_at']  = self::iso( $this->now() );
		$state                = $this->judge( $trial, $block['payload'], $block['signature'], false, $message );
		if ( is_array( $state['license'] ) && ! empty( $state['license']['trial'] ) ) {
			$this->save( array_merge( $this->load(), array_intersect_key( $trial, array_flip( array( 'trial', 'license_key', 'instance_id', 'payload', 'signature', 'checked_at' ) ) ) ) );
		}
		return $state;
	}

	public function check() {
		$saved = $this->load();
		if ( '' !== $this->managed_key && $this->managed_key !== $saved['license_key'] ) {
			$result = $this->activate( $this->managed_key );
			if ( $result['valid'] || ! $saved['license_key'] ) {
				return $result;
			}
			$saved = $this->load();
		}
		if ( ! $saved['license_key'] && $saved['trial'] ) {
			return $this->start_trial();
		}
		if ( ! $saved['license_key'] || ! $saved['instance_id'] ) {
			return $this->status();
		}
		$reply = $this->call( 'validate', $saved );
		if ( null === $reply || (int) $reply['status'] >= 500 ) {
			return $this->status();
		}
		$saved['checked_at'] = self::iso( $this->now() );
		$json                = $reply['json'];
		$block               = self::block( $json );
		$message             = self::text( $json, 'error' );
		$code                = self::text( $json, 'error_code' );
		if ( 404 === (int) $reply['status'] ) {
			$gone               = 'instance_not_found' === $code || ( ! $code && null !== $message && false !== strpos( $message, 'instance' ) );
			$saved['payload']   = null;
			$saved['signature'] = null;
			if ( $gone ) {
				$saved['instance_id'] = null;
			}
			$this->save( $saved );
			return $this->state( $saved, false, $gone ? 'not_activated' : 'no_license', null, false, $message, array( 'error_code' => $code ) );
		}
		if ( ! $block ) {
			return $this->status();
		}
		$next              = $saved;
		$next['payload']   = $block['payload'];
		$next['signature'] = $block['signature'];
		$license           = self::verify_signature( $block['payload'], $block['signature'], $this->public_keys ) ? self::decode_payload( $block['payload'] ) : null;
		$refusal           = null !== $code ? $code : ( is_array( $license ) && isset( $license['error_code'] ) ? $license['error_code'] : '' );
		if ( is_array( $license ) && ( true === ( isset( $license['valid'] ) ? $license['valid'] : null ) || in_array( $refusal, self::$kept_refusals, true ) ) ) {
			$this->save( $next );
		} else {
			$current               = $this->load();
			$current['checked_at'] = $saved['checked_at'];
			$this->save( $current );
		}
		$state               = $this->judge( $next, $block['payload'], $block['signature'], false, $message );
		$state['error_code'] = $code;
		return $state;
	}

	public function deactivate() {
		$saved = $this->load();
		if ( ! $saved['license_key'] || ! $saved['instance_id'] ) {
			$this->forget();
			return array(
				'ok'      => true,
				'message' => null,
			);
		}
		$reply = $this->call( 'deactivate', $saved );
		if ( null === $reply ) {
			return array(
				'ok'      => false,
				'message' => self::UNREACHABLE,
			);
		}
		$ok = ( isset( $reply['json']['deactivated'] ) && true === $reply['json']['deactivated'] ) || 404 === (int) $reply['status'];
		if ( $ok ) {
			$this->forget();
		}
		return array(
			'ok'      => $ok,
			'message' => $ok ? null : self::text( $reply['json'], 'error' ),
		);
	}

	public function forget() {
		$saved = $this->load();
		$fresh = self::empty_state();
		foreach ( array( 'beta', 'beta_allowed', 'device_secret' ) as $keep ) {
			if ( isset( $saved[ $keep ] ) ) {
				$fresh[ $keep ] = $saved[ $keep ];
			}
		}
		$this->save( $fresh );
	}

	public function features() {
		$state = $this->status();
		if ( ! $state['valid'] || ! isset( $state['license']['features'] ) || ! is_array( $state['license']['features'] ) ) {
			return array();
		}
		return array_values( array_filter( $state['license']['features'], 'is_string' ) );
	}

	public function has_feature( $code ) {
		return in_array( (string) $code, $this->features(), true );
	}

	private static function has_code( array $state, $code ) {
		return $state['valid'] && isset( $state['license']['features'] ) && is_array( $state['license']['features'] ) && in_array( (string) $code, $state['license']['features'], true );
	}

	public function check_feature( $code ) {
		$code = (string) $code;
		if ( '' === $code ) {
			return false;
		}
		$nonce       = self::b64url( random_bytes( 18 ) );
		$this->extra = array(
			'feature'      => $code,
			'nonce'        => $nonce,
			'count_launch' => 'false',
		);
		try {
			$state = $this->check();
		} finally {
			$this->extra = array();
		}
		if ( ! self::has_code( $state, $code ) ) {
			return false;
		}
		return ! empty( $state['offline'] ) || ( isset( $state['license']['nonce'] ) && $state['license']['nonce'] === $nonce );
	}

	public function verify( $feature = null ) {
		$state = $this->status();
		if ( ! $state['valid'] ) {
			return false;
		}
		return null === $feature || self::has_code( $state, $feature );
	}

	public static function is_strict_checkpoint( $product_id, $app_version, $seed, $name ) {
		return ord( hash( 'sha256', "purple-checkpoint-v1:{$product_id}:{$app_version}:{$seed}:{$name}", true )[0] ) < 128;
	}

	public static function debugger_attached() {
		if ( 'phpdbg' === PHP_SAPI ) {
			return true;
		}
		if ( function_exists( 'xdebug_is_debugger_active' ) && xdebug_is_debugger_active() ) {
			return true;
		}
		if ( extension_loaded( 'xdebug' ) && ! function_exists( 'xdebug_is_debugger_active' ) && ini_get( 'xdebug.remote_enable' ) ) {
			return true;
		}
		return false;
	}

	public function checkpoint( $name, $feature = null ) {
		$name = (string) $name;
		if ( '' === $name || ! $this->verify( $feature ) ) {
			return false;
		}
		$state = $this->status();
		$seed  = isset( $state['license']['check_seed'] ) && is_string( $state['license']['check_seed'] ) ? $state['license']['check_seed'] : '';
		if ( ! self::is_strict_checkpoint( $this->product_id, $this->app_version, $seed, $name ) ) {
			return true;
		}
		return ! ( $this->anti_debug && self::debugger_attached() );
	}

	public function bundle() {
		$state = $this->status();
		if ( ! $state['valid'] || empty( $state['license']['bundle'] ) || ! is_array( $state['license']['bundle'] ) ) {
			return null;
		}
		$b = $state['license']['bundle'];
		return array(
			'id'      => isset( $b['id'] ) ? (string) $b['id'] : '',
			'name'    => isset( $b['name'] ) ? (string) $b['name'] : '',
			'tier_id' => isset( $b['tier_id'] ) ? (string) $b['tier_id'] : null,
			'tier'    => isset( $b['tier'] ) ? (string) $b['tier'] : null,
		);
	}

	public function protected_values() {
		$state = $this->status();
		$saved = $this->load();
		if ( ! $state['valid'] || empty( $state['license']['protected'] ) || ! is_array( $state['license']['protected'] ) || empty( $saved['device_secret'] ) || empty( $saved['instance_id'] ) ) {
			return array();
		}
		$plain = self::open_sealed( $saved['device_secret'], $saved['instance_id'], $state['license']['protected'] );
		$json  = null === $plain ? null : json_decode( $plain, true );
		return is_array( $json ) ? $json : array();
	}

	public function protected_value( $name ) {
		$values = $this->protected_values();
		return isset( $values[ $name ] ) && is_string( $values[ $name ] ) ? $values[ $name ] : null;
	}

	public function beta() {
		$saved = $this->load();
		return (bool) $saved['beta'];
	}

	public function set_beta( $on ) {
		$saved         = $this->load();
		$saved['beta'] = (bool) $on;
		$this->save( $saved );
	}

	public static function compare_versions( $a, $b ) {
		$split = static function ( $v ) {
			$v    = preg_replace( '/^v/i', '', trim( (string) $v ) );
			$at   = strpos( $v, '-' );
			$main = false === $at ? $v : substr( $v, 0, $at );
			$pre  = false === $at ? '' : substr( $v, $at + 1 );
			return array( array_map( 'trim', preg_split( '/[.+_]/', $main ) ), '' === $pre ? null : explode( '.', $pre ) );
		};
		$part  = static function ( $x, $y ) {
			$x  = null === $x ? '0' : $x;
			$y  = null === $y ? '0' : $y;
			$xn = 1 === preg_match( '/^\d+$/', $x );
			$yn = 1 === preg_match( '/^\d+$/', $y );
			if ( $xn && $yn ) {
				$x = ltrim( $x, '0' );
				$y = ltrim( $y, '0' );
				if ( strlen( $x ) !== strlen( $y ) ) {
					return strlen( $x ) < strlen( $y ) ? -1 : 1;
				}
				return max( -1, min( 1, strcmp( $x, $y ) ) );
			}
			if ( $xn !== $yn ) {
				return $xn ? 1 : -1;
			}
			return max( -1, min( 1, strcmp( $x, $y ) ) );
		};
		list( $am, $ap ) = $split( $a );
		list( $bm, $bp ) = $split( $b );
		$n               = max( count( $am ), count( $bm ) );
		for ( $i = 0; $i < $n; $i++ ) {
			$d = $part( isset( $am[ $i ] ) ? $am[ $i ] : null, isset( $bm[ $i ] ) ? $bm[ $i ] : null );
			if ( 0 !== $d ) {
				return $d;
			}
		}
		if ( null === $ap && null === $bp ) {
			return 0;
		}
		if ( null === $ap ) {
			return 1;
		}
		if ( null === $bp ) {
			return -1;
		}
		$n = max( count( $ap ), count( $bp ) );
		for ( $i = 0; $i < $n; $i++ ) {
			if ( ! isset( $ap[ $i ] ) ) {
				return -1;
			}
			if ( ! isset( $bp[ $i ] ) ) {
				return 1;
			}
			$d = $part( $ap[ $i ], $bp[ $i ] );
			if ( 0 !== $d ) {
				return $d;
			}
		}
		return 0;
	}

	public function check_for_updates( array $options = array() ) {
		$saved = $this->load();
		$beta  = isset( $options['beta'] ) ? (bool) $options['beta'] : (bool) $saved['beta'];
		$body  = array(
			'product_id' => $this->product_id,
			'version'    => $this->app_version,
			'platform'   => 'wordpress',
			'arch'       => 'any',
			'channel'    => $beta ? 'beta' : 'stable',
		);
		if ( ! empty( $options['os_version'] ) && preg_match( '/^\d+(\.\d+){0,3}$/', (string) $options['os_version'] ) ) {
			$body['os_version'] = (string) $options['os_version'];
		}
		if ( $saved['license_key'] ) {
			$body['license_key'] = $saved['license_key'];
		}
		if ( $saved['instance_id'] ) {
			$body['instance_id'] = $saved['instance_id'];
		}
		$none  = function ( $error, $needs_license = false ) use ( $saved ) {
			return array(
				'available'     => false,
				'update'        => null,
				'channel'       => 'stable',
				'beta_allowed'  => (bool) $saved['beta_allowed'],
				'blocked'       => null,
				'error'         => $error,
				'needs_license' => $needs_license,
			);
		};
		$reply = $this->post( '/v1/updates', $body );
		if ( ! is_array( $reply ) || ! isset( $reply['json'] ) || ! is_array( $reply['json'] ) ) {
			return $none( "Couldn't reach the update server." );
		}
		$json = $reply['json'];
		if ( 401 === (int) $reply['status'] ) {
			return $none( self::text( $json, 'error' ), true );
		}
		if ( (int) $reply['status'] < 200 || (int) $reply['status'] >= 300 ) {
			$error = self::text( $json, 'error' );
			return $none( null !== $error ? $error : 'HTTP ' . (int) $reply['status'] );
		}
		$allowed = isset( $json['beta_allowed'] ) && true === $json['beta_allowed'];
		if ( $saved['beta_allowed'] !== $allowed ) {
			$current                 = $this->load();
			$current['beta_allowed'] = $allowed;
			$this->save( $current );
		}
		$update = null;
		if ( isset( $json['latest'] ) && is_array( $json['latest'] ) ) {
			$l      = $json['latest'];
			$f      = isset( $l['file'] ) && is_array( $l['file'] ) ? $l['file'] : null;
			$update = array(
				'version'     => isset( $l['version'] ) ? (string) $l['version'] : '',
				'channel'     => isset( $l['channel'] ) && 'beta' === $l['channel'] ? 'beta' : 'stable',
				'released_at' => isset( $l['released_at'] ) ? (string) $l['released_at'] : null,
				'notes'       => isset( $l['notes'] ) ? (string) $l['notes'] : '',
				'notes_html'  => isset( $l['notes_html'] ) ? (string) $l['notes_html'] : '',
				'install'     => isset( $l['install'] ) && 'manual' === $l['install'] ? 'manual' : 'in_app',
				'page_url'    => isset( $l['page_url'] ) && is_string( $l['page_url'] ) ? $l['page_url'] : null,
				'critical'    => isset( $l['critical'] ) && true === $l['critical'],
				'file'        => $f ? array(
					'url'      => isset( $f['url'] ) ? (string) $f['url'] : '',
					'filename' => isset( $f['filename'] ) ? (string) $f['filename'] : '',
					'size'     => isset( $f['size'] ) ? (int) $f['size'] : 0,
					'sha256'   => isset( $f['sha256'] ) && is_string( $f['sha256'] ) ? strtolower( $f['sha256'] ) : null,
					'min_os'   => isset( $f['min_os'] ) && is_string( $f['min_os'] ) ? $f['min_os'] : null,
				) : null,
			);
		}
		if ( $update && self::compare_versions( $update['version'], $this->app_version ) <= 0 ) {
			$update = null;
		}
		$blocked = isset( $json['blocked'] ) && is_array( $json['blocked'] ) ? array(
			'version' => isset( $json['blocked']['version'] ) ? (string) $json['blocked']['version'] : '',
			'reason'  => isset( $json['blocked']['reason'] ) ? (string) $json['blocked']['reason'] : '',
			'message' => isset( $json['blocked']['message'] ) ? (string) $json['blocked']['message'] : '',
		) : null;
		if ( $blocked && self::compare_versions( $blocked['version'], $this->app_version ) <= 0 ) {
			$blocked = null;
		}
		return array(
			'available'     => null !== $update && isset( $json['update_available'] ) && true === $json['update_available'],
			'update'        => $update,
			'channel'       => isset( $json['channel'] ) && 'beta' === $json['channel'] ? 'beta' : 'stable',
			'beta_allowed'  => $allowed,
			'blocked'       => $blocked,
			'error'         => null,
			'needs_license' => false,
		);
	}
}
