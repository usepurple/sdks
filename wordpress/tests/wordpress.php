<?php

define( 'ABSPATH', __DIR__ . '/' );
define( 'WPINC', 'wp-includes' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );
define( 'WP_PLUGIN_DIR', '/srv/site/wp-content/plugins' );

$GLOBALS['wp'] = array(
	'options'    => array(),
	'transients' => array(),
	'hooks'      => array(),
	'scheduled'  => array(),
	'http'       => null,
	'downloads'  => array(),
	'can'        => true,
	'version'    => '6.7.1',
);

class WP_Error {
	public $code;
	public $message;

	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}

	public function get_error_code() {
		return $this->code;
	}
}

class Theme_Stub {
	public function exists() {
		return false;
	}

	public function get( $field ) {
		return '';
	}
}

function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['wp']['hooks'][ $hook ][] = $callback;
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function do_action( $hook, ...$args ) {
}
function register_deactivation_hook( $file, $callback ) {
	add_action( 'deactivate_' . $file, $callback );
}
function wp_normalize_path( $path ) {
	return str_replace( '\\', '/', $path );
}
function get_theme_root() {
	return '/srv/site/wp-content/themes';
}
function trailingslashit( $s ) {
	return rtrim( $s, '/\\' ) . '/';
}
function untrailingslashit( $s ) {
	return rtrim( $s, '/\\' );
}
function plugin_basename( $file ) {
	return ltrim( str_replace( WP_PLUGIN_DIR, '', $file ), '/' );
}
function get_file_data( $file, $headers ) {
	return array(
		'Name'    => 'My Plugin',
		'Version' => '1.2.0',
	);
}
function wp_get_theme( $slug ) {
	return new Theme_Stub();
}
function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $key ) );
}
function sanitize_text_field( $s ) {
	return trim( $s );
}
function wp_unslash( $s ) {
	return $s;
}
function is_multisite() {
	return false;
}
function is_network_admin() {
	return false;
}
function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['wp']['options'] ) ? $GLOBALS['wp']['options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['wp']['options'][ $name ] = $value;
	return true;
}
function delete_option( $name ) {
	unset( $GLOBALS['wp']['options'][ $name ] );
}
function get_site_option( $name, $default = false ) {
	return get_option( 'site:' . $name, $default );
}
function update_site_option( $name, $value ) {
	return update_option( 'site:' . $name, $value );
}
function delete_site_option( $name ) {
	delete_option( 'site:' . $name );
}
function get_transient( $name ) {
	return isset( $GLOBALS['wp']['transients'][ $name ] ) ? $GLOBALS['wp']['transients'][ $name ] : false;
}
function set_transient( $name, $value, $ttl = 0 ) {
	$GLOBALS['wp']['transients'][ $name ] = $value;
}
function delete_transient( $name ) {
	unset( $GLOBALS['wp']['transients'][ $name ] );
}
function get_site_transient( $name ) {
	return get_transient( 'site:' . $name );
}
function set_site_transient( $name, $value, $ttl = 0 ) {
	set_transient( 'site:' . $name, $value, $ttl );
}
function delete_site_transient( $name ) {
	delete_transient( 'site:' . $name );
}
function home_url() {
	return 'https://Example.com/shop/';
}
function network_home_url() {
	return home_url();
}
function admin_url( $path = '' ) {
	return 'https://example.com/shop/wp-admin/' . $path;
}
function network_admin_url( $path = '' ) {
	return admin_url( 'network/' . $path );
}
function add_query_arg( $key, $value, $url ) {
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . $key . '=' . rawurlencode( $value );
}
function get_bloginfo( $what ) {
	return $GLOBALS['wp']['version'];
}
function wp_json_encode( $data ) {
	return json_encode( $data );
}
function wp_remote_post( $url, $args ) {
	$GLOBALS['wp']['last_request'] = array( $url, $args );
	$GLOBALS['wp']['posts']        = isset( $GLOBALS['wp']['posts'] ) ? $GLOBALS['wp']['posts'] + 1 : 1;
	return call_user_func( $GLOBALS['wp']['http'], $url, json_decode( $args['body'], true ) );
}
function wp_remote_retrieve_body( $r ) {
	return json_encode( $r['json'] );
}
function wp_remote_retrieve_response_code( $r ) {
	return $r['status'];
}
function wp_next_scheduled( $hook ) {
	return isset( $GLOBALS['wp']['scheduled'][ $hook ] ) ? $GLOBALS['wp']['scheduled'][ $hook ] : false;
}
function wp_schedule_event( $time, $recurrence, $hook ) {
	$GLOBALS['wp']['scheduled'][ $hook ] = $time;
}
function wp_clear_scheduled_hook( $hook ) {
	unset( $GLOBALS['wp']['scheduled'][ $hook ] );
}
function current_user_can( $cap ) {
	return $GLOBALS['wp']['can'];
}
function get_current_user_id() {
	return 1;
}
function is_admin() {
	return ! empty( $GLOBALS['wp']['admin'] );
}
function wp_doing_ajax() {
	return false;
}
function __( $s, $domain = '' ) {
	return $s;
}
function esc_html__( $s, $domain = '' ) {
	return htmlspecialchars( $s, ENT_QUOTES );
}
function esc_html( $s ) {
	return htmlspecialchars( (string) $s, ENT_QUOTES );
}
function esc_attr( $s ) {
	return htmlspecialchars( (string) $s, ENT_QUOTES );
}
function esc_url( $s ) {
	return htmlspecialchars( (string) $s, ENT_QUOTES );
}
function wp_kses_post( $s ) {
	return $s;
}
function checked( $a, $b, $echo ) {
	return $a === $b ? ' checked="checked"' : '';
}
function wp_nonce_field( $action ) {
	echo '<input type="hidden" name="_wpnonce" value="nonce">';
}
function date_i18n( $format, $time ) {
	return gmdate( 'F j, Y', $time );
}
function wp_is_auto_update_enabled_for_type( $type ) {
	return true;
}
function add_submenu_page( $parent, $title, $label, $cap, $slug, $callback ) {
	$GLOBALS['wp']['menu'] = array( $parent, $title, $label, $cap, $slug );
}
function download_url( $url, $timeout ) {
	$GLOBALS['wp']['downloads'][] = $url;
	$path                         = tempnam( sys_get_temp_dir(), 'purple' );
	file_put_contents( $path, 'zip bytes' );
	return $path;
}
function wp_delete_file( $path ) {
	@unlink( $path );
}

require dirname( __DIR__ ) . '/purple/purple.php';

use UsePurple\WordPress\License;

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

$vectors = json_decode( file_get_contents( dirname( __DIR__, 2 ) . '/testdata/vectors.json' ), true );
$sig     = $vectors['signature'];
$machine = 'wordpress:example.com/shop';
$device  = UsePurple\WordPress\Client::device_id_for( 'prod_test', $machine );
$fixed   = array(
	'license_id'  => 'lic_test',
	'product_id'  => 'prod_test',
	'tier'        => 'Pro',
	'status'      => 'active',
	'valid'       => true,
	'instance_id' => 'inst-9',
	'device'      => $device,
	'activation_limit' => 3,
	'activation_usage' => 1,
	'expires_at'  => null,
	'checked_at'  => gmdate( 'Y-m-d\TH:i:s\Z' ),
	'valid_until' => gmdate( 'Y-m-d\TH:i:s\Z', time() + 14 * DAY_IN_SECONDS ),
	'features'    => array( 'pro_blocks' ),
);
$secret  = sodium_crypto_sign_keypair();
$public  = base64_encode( sodium_crypto_sign_publickey( $secret ) );
$payload = rtrim( strtr( base64_encode( json_encode( $fixed ) ), '+/', '-_' ), '=' );
$signed  = rtrim( strtr( base64_encode( sodium_crypto_sign_detached( $payload, sodium_crypto_sign_secretkey( $secret ) ) ), '+/', '-_' ), '=' );
$zip_sha = hash( 'sha256', 'zip bytes' );
$sha_now = $zip_sha;
$install = 'in_app';

$GLOBALS['wp']['http'] = function ( $url, $body ) use ( $payload, $signed, &$sha_now, &$install ) {
	$path = parse_url( $url, PHP_URL_PATH );
	if ( '/v1/licenses/activate' === $path ) {
		return array(
			'status' => 200,
			'json'   => array(
				'activated' => true,
				'instance'  => array( 'id' => 'inst-9' ),
				'purple'    => array(
					'payload'   => $payload,
					'signature' => $signed,
				),
			),
		);
	}
	if ( '/v1/updates' === $path ) {
		return array(
			'status' => 200,
			'json'   => array(
				'update_available' => true,
				'channel'          => 'stable',
				'beta_allowed'     => false,
				'latest'           => array(
					'version'     => '1.3.0',
					'released_at' => '2026-12-01T00:00:00Z',
					'notes_html'  => '<p>Faster.</p>',
					'install'     => $install,
					'page_url'    => 'https://example.org/my-plugin',
					'critical'    => false,
					'file'        => array(
						'url'      => 'https://api.usepurple.dev/v1/updates/download/rf_1.lic_1.9.sig',
						'filename' => 'my-plugin.zip',
						'size'     => 9,
						'sha256'   => $sha_now,
						'min_os'   => '6.2',
					),
				),
				'blocked'          => null,
			),
		);
	}
	return null;
};

$license = License::register(
	array(
		'product_id'  => 'prod_test',
		'public_keys' => array( $public ),
		'file'        => WP_PLUGIN_DIR . '/my-plugin/my-plugin.php',
	)
);

expect( 'registering twice gives the same license', License::register(
	array(
		'product_id'  => 'prod_test',
		'public_keys' => array( $public ),
		'file'        => WP_PLUGIN_DIR . '/my-plugin/my-plugin.php',
	)
) === $license );
expect( 'the slug comes from the folder', 'my-plugin' === $license->slug() && '1.2.0' === $license->version() );
expect( 'update filters are hooked', isset( $GLOBALS['wp']['hooks']['pre_set_site_transient_update_plugins'], $GLOBALS['wp']['hooks']['plugins_api'], $GLOBALS['wp']['hooks']['upgrader_pre_download'] ) );
expect( 'the plugin gets a License link', isset( $GLOBALS['wp']['hooks']['plugin_action_links_my-plugin/my-plugin.php'] ) );

$license->schedule();
expect( 'a daily check is scheduled', false !== wp_next_scheduled( 'purple_check_my-plugin' ) );
$license->add_menu();
expect( 'the license page goes under Settings', 'options-general.php' === $GLOBALS['wp']['menu'][0] && 'my-plugin-license' === $GLOBALS['wp']['menu'][4] );
expect( 'the page address is right', 'https://example.com/shop/wp-admin/options-general.php?page=my-plugin-license' === $license->page_url() );

expect( 'no key is not valid', ! $license->is_valid() );
ob_start();
$license->plugin_row( 'my-plugin/my-plugin.php', array() );
$row = ob_get_clean();
expect( 'the plugin row asks for a key', false !== strpos( $row, 'Enter your license key' ) );
ob_start();
$license->render_form();
$form = ob_get_clean();
expect( 'the form has a key field', false !== strpos( $form, 'name="purple_key"' ) && false !== strpos( $form, 'value="activate"' ) );

$state = $license->activate( 'PRPL-ABCDE-12345' );
expect( 'activation works through WordPress', $state['valid'] && $license->is_valid() );
$sent = json_decode( $GLOBALS['wp']['last_request'][1]['body'], true );
expect( 'the site address is the device name', 'example.com/shop' === $sent['instance_name'] && $device === $sent['fingerprint'] );
expect( 'the user agent names the SDK', 0 === strpos( $GLOBALS['wp']['last_request'][1]['headers']['User-Agent'], 'purple-wordpress/' ) );
expect( 'tier features work', $license->has_feature( 'pro_blocks' ) && ! $license->has_feature( 'other' ) );
expect( 'the state is saved in an option', isset( $GLOBALS['wp']['options']['purple_license_my-plugin']['payload'] ) );

ob_start();
$license->render_form();
$form = ob_get_clean();
expect( 'the form shows the active license', false !== strpos( $form, 'Active' ) && false !== strpos( $form, '1 of 3 sites' ) && false !== strpos( $form, '12345' ) && false === strpos( $form, 'ABCDE' ) );
ob_start();
$license->plugin_row( 'my-plugin/my-plugin.php', array() );
expect( 'an active license adds no plugin row', '' === ob_get_clean() );

$transient = $license->plugin_updates( (object) array( 'response' => array() ) );
$item      = $transient->response['my-plugin/my-plugin.php'];
expect( 'the update shows on the Updates screen', '1.3.0' === $item->new_version && 'my-plugin' === $item->slug && '6.2' === $item->requires && false !== strpos( $item->package, '/v1/updates/download/' ) );
$sent = json_decode( $GLOBALS['wp']['last_request'][1]['body'], true );
expect( 'updates ask for the wordpress platform with the site version', 'wordpress' === $sent['platform'] && '6.7.1' === $sent['os_version'] && 'PRPL-ABCDE-12345' === $sent['license_key'] );

$posts = $GLOBALS['wp']['posts'];
$license->plugin_updates( (object) array( 'response' => array() ) );
expect( 'a second update check uses the saved answer', $posts === $GLOBALS['wp']['posts'] );
$GLOBALS['wp']['admin'] = true;
$GLOBALS['pagenow']     = 'update-core.php';
$_GET['force-check']    = '1';
$license->plugin_updates( (object) array( 'response' => array() ) );
expect( 'Check again on the Updates screen asks purple again', $posts + 1 === $GLOBALS['wp']['posts'] );
$license->plugin_updates( (object) array( 'response' => array() ) );
expect( 'Check again asks purple only once per page load', $posts + 1 === $GLOBALS['wp']['posts'] );
unset( $_GET['force-check'], $GLOBALS['pagenow'] );
$GLOBALS['wp']['admin'] = false;

$requests = count( $GLOBALS['wp']['downloads'] );
$info     = $license->plugin_info( false, 'plugin_information', (object) array( 'slug' => 'my-plugin' ) );
expect( 'View details shows the release notes', '1.3.0' === $info->version && '<p>Faster.</p>' === $info->sections['changelog'] );
expect( 'other plugins are left alone', 'untouched' === $license->plugin_info( 'untouched', 'plugin_information', (object) array( 'slug' => 'other' ) ) );

$path = $license->pre_download( false, $item->package, null, array( 'plugin' => 'my-plugin/my-plugin.php' ) );
expect( 'the download is checked and handed to WordPress', is_string( $path ) && file_exists( $path ) && 'zip bytes' === file_get_contents( $path ) );
@unlink( $path );
expect( 'another plugin download is left alone', false === $license->pre_download( false, 'https://example.org/other.zip', null, array( 'plugin' => 'other/other.php' ) ) );

$sha_now = str_repeat( '0', 64 );
$bad     = $license->pre_download( false, $item->package, null, array( 'plugin' => 'my-plugin/my-plugin.php' ) );
expect( 'a file that fails its checksum is refused', is_wp_error( $bad ) && 'purple_checksum' === $bad->get_error_code() );

$install = 'manual';
$license->forget_update();
$transient = $license->plugin_updates( (object) array( 'response' => array() ) );
$manual    = $transient->response['my-plugin/my-plugin.php'];
expect( 'a manual release is shown without an automatic download', '1.3.0' === $manual->new_version && '' === $manual->package && 'https://example.org/my-plugin' === $manual->url );
$install = 'in_app';

$mine = 'my-plugin/my-plugin.php';
$license->forget_update();
$after = $license->plugin_updates(
	(object) array(
		'response' => array(),
		'checked'  => array( $mine => '1.3.0' ),
	)
);
expect( 'right after updating to 1.3.0 it isn\'t offered again in the same page load', ! isset( $after->response[ $mine ] ) && '1.3.0' === $after->no_update[ $mine ]->new_version );
$stuck  = (object) array(
	'response'  => array( $mine => (object) array( 'new_version' => '1.3.0' ) ),
	'no_update' => array(),
	'checked'   => array( $mine => '1.3.0' ),
);
$healed = $license->listed_plugin( $stuck );
expect( 'a saved offer for the installed version is cleared when WordPress reads it', ! isset( $healed->response[ $mine ] ) && '1.3.0' === $healed->no_update[ $mine ]->new_version );
$older = $license->listed_plugin(
	(object) array(
		'response' => array( $mine => (object) array( 'new_version' => '1.2.9' ) ),
		'checked'  => array( $mine => '1.3.0' ),
	)
);
expect( 'a saved offer for an older version is cleared too', ! isset( $older->response[ $mine ] ) );
$waiting = $license->listed_plugin(
	(object) array(
		'response' => array( $mine => (object) array( 'new_version' => '1.3.0' ) ),
		'checked'  => array( $mine => '1.2.0' ),
	)
);
expect( 'a real offer is left as it is', '1.3.0' === $waiting->response[ $mine ]->new_version );
$listed = $license->listed_plugin(
	(object) array(
		'response'  => array(),
		'no_update' => array(),
		'checked'   => array( $mine => '1.2.0' ),
	)
);
expect( 'the plugin is listed even before a check, so auto-updates can be turned on', isset( $listed->response[ $mine ] ) || isset( $listed->no_update[ $mine ] ) );
$license->plugin_updates( (object) array( 'response' => array(), 'checked' => array( $mine => '1.2.0' ) ) );
$found = $license->listed_plugin(
	(object) array(
		'response'  => array(),
		'no_update' => array( $mine => (object) array( 'new_version' => '1.2.0' ) ),
		'checked'   => array( $mine => '1.2.0' ),
	)
);
expect( 'an update purple already found shows even if WordPress last saw none', isset( $found->response[ $mine ] ) && '1.3.0' === $found->response[ $mine ]->new_version && ! isset( $found->no_update[ $mine ] ) );
$GLOBALS['wp']['posts_before_read'] = $GLOBALS['wp']['posts'];
$license->forget_update();
$license->listed_plugin( (object) array( 'checked' => array( $mine => '1.2.0' ) ) );
expect( 'reading the list never asks purple', $GLOBALS['wp']['posts_before_read'] === $GLOBALS['wp']['posts'] );

$GLOBALS['wp']['version'] = '6.1.0';
$license->forget_update();
$GLOBALS['wp']['http'] = function ( $url, $body ) {
	return array(
		'status' => 200,
		'json'   => array(
			'update_available' => false,
			'beta_allowed'     => false,
			'latest'           => null,
			'blocked'          => array(
				'version' => '2.0.0',
				'reason'  => 'renew',
				'message' => 'This update came out after your license ended. Renew to get it.',
			),
		),
	);
};
$transient = $license->plugin_updates( (object) array( 'response' => array( 'my-plugin/my-plugin.php' => 'old' ) ) );
expect( 'no update moves the plugin to no_update', ! isset( $transient->response['my-plugin/my-plugin.php'] ) && '1.2.0' === $transient->no_update['my-plugin/my-plugin.php']->new_version );
ob_start();
$license->plugin_row( 'my-plugin/my-plugin.php', array() );
expect( 'a blocked update says why on the plugin row', false !== strpos( ob_get_clean(), 'Renew to get it' ) );

$GLOBALS['wp']['http'] = function ( $url, $body ) {
	return array(
		'status' => 200,
		'json'   => array( 'deactivated' => true ),
	);
};
$result = $license->deactivate();
expect( 'deactivate frees the site', $result['ok'] && ! $license->is_valid() );

$theme = License::register(
	array(
		'product_id'  => 'prod_theme',
		'public_keys' => array( $public ),
		'file'        => '/srv/site/wp-content/themes/my-theme/functions.php',
		'version'     => '3.0.0',
		'name'        => 'My Theme',
	)
);
expect( 'a theme is told apart from a plugin', 'my-theme' === $theme->slug() && isset( $GLOBALS['wp']['hooks']['pre_set_site_transient_update_themes'] ) );
$theme->add_menu();
expect( 'a theme license page goes under Appearance', 'themes.php' === $GLOBALS['wp']['menu'][0] );

$theme_list = $theme->listed_theme(
	(object) array(
		'response' => array( 'my-theme' => array( 'new_version' => '3.0.0' ) ),
		'checked'  => array( 'my-theme' => '3.0.0' ),
	)
);
expect( 'a theme isn\'t offered the version it already has', ! isset( $theme_list->response['my-theme'] ) && '3.0.0' === $theme_list->no_update['my-theme']['new_version'] );

$branded = License::register(
	array(
		'product_id'   => 'prod_branded',
		'public_keys'  => array( $public ),
		'file'         => WP_PLUGIN_DIR . '/branded/branded.php',
		'icons'        => array(
			'2x' => 'https://example.org/icon-256x256.png',
			'1x' => 'https://example.org/icon-128x128.png',
		),
		'banners'      => false,
		'auto_updates' => true,
	)
);
$art     = $branded->listed_plugin( (object) array( 'checked' => array( 'branded/branded.php' => '1.2.0' ) ) );
$entry   = isset( $art->response['branded/branded.php'] ) ? $art->response['branded/branded.php'] : $art->no_update['branded/branded.php'];
expect( 'icons set in the options show on the Updates screen', 'https://example.org/icon-256x256.png' === $entry->icons['2x'] && array() === $entry->banners );
expect( 'without icons nothing is shown', array() === $license->art( 'icons' ) );
$branded->admin_init();
$license->admin_init();
expect( 'auto-updates can be on by default', in_array( 'branded/branded.php', get_site_option( 'auto_update_plugins', array() ), true ) );
expect( 'auto-updates stay off unless asked for', ! in_array( 'my-plugin/my-plugin.php', get_site_option( 'auto_update_plugins', array() ), true ) );
update_site_option( 'auto_update_plugins', array() );
$branded->admin_init();
expect( 'turning auto-updates off is remembered', array() === get_site_option( 'auto_update_plugins', array() ) );

expect( 'the library alone adds no settings page', ! class_exists( 'UsePurple\\WordPress\\Settings', false ) );
require_once dirname( __DIR__ ) . '/purple/src/Settings.php';
expect( 'public keys are read one per line', array( 'a+b/c=', 'd-e_f' ) === UsePurple\WordPress\Settings::keys( " a+b/c=\n\n d-e_f , " ) );

echo "{$passes} passed, {$failures} failed\n";
exit( $failures ? 1 : 0 );
