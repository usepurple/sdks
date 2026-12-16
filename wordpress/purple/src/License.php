<?php

namespace UsePurple\WordPress;

defined( 'ABSPATH' ) || exit;

final class License {
	const UPDATE_CACHE = 21600;

	private static $registered = array();

	private $o;
	private $type;
	private $file;
	private $slug;
	private $basename;
	private $name;
	private $version;
	private $network;
	private $id;
	private $client = null;
	private $state  = null;
	private $forced = false;

	public static function register( array $options ) {
		$license = new self( $options );
		if ( isset( self::$registered[ $license->id ] ) ) {
			return self::$registered[ $license->id ];
		}
		self::$registered[ $license->id ] = $license;
		$license->hook();
		return $license;
	}

	public static function get( $slug ) {
		$id = sanitize_key( $slug );
		return isset( self::$registered[ $id ] ) ? self::$registered[ $id ] : null;
	}

	private function __construct( array $options ) {
		foreach ( array( 'product_id', 'public_keys', 'file' ) as $required ) {
			if ( empty( $options[ $required ] ) ) {
				throw new \InvalidArgumentException( "purple: {$required} is required." );
			}
		}
		$this->o    = array_merge(
			array(
				'api_base'     => Client::DEFAULT_API,
				'type'         => null,
				'slug'         => null,
				'name'         => null,
				'version'      => null,
				'menu'         => array(),
				'updates'      => true,
				'beta'         => false,
				'trial'        => false,
				'network'      => null,
				'key_constant' => null,
				'capability'   => null,
				'timeout'      => 10,
				'icons'        => null,
				'banners'      => null,
				'auto_updates' => false,
				'anti_debug'   => false,
			),
			$options
		);
		$this->file = wp_normalize_path( (string) $this->o['file'] );
		$themes     = wp_normalize_path( get_theme_root() );
		$this->type = in_array( $this->o['type'], array( 'plugin', 'theme' ), true ) ? $this->o['type'] : ( 0 === strpos( $this->file, trailingslashit( $themes ) ) ? 'theme' : 'plugin' );
		if ( 'theme' === $this->type ) {
			$this->slug     = $this->o['slug'] ? (string) $this->o['slug'] : basename( is_dir( $this->file ) ? $this->file : dirname( $this->file ) );
			$this->basename = $this->slug;
			$theme          = wp_get_theme( $this->slug );
			$this->name     = $this->o['name'] ? (string) $this->o['name'] : ( $theme->exists() ? $theme->get( 'Name' ) : $this->slug );
			$this->version  = $this->o['version'] ? (string) $this->o['version'] : ( $theme->exists() ? $theme->get( 'Version' ) : '' );
		} else {
			$this->basename = plugin_basename( $this->file );
			$dir            = dirname( $this->basename );
			$this->slug     = $this->o['slug'] ? (string) $this->o['slug'] : ( '.' === $dir ? basename( $this->basename, '.php' ) : $dir );
			$headers        = get_file_data(
				$this->file,
				array(
					'Name'    => 'Plugin Name',
					'Version' => 'Version',
				)
			);
			$this->name     = $this->o['name'] ? (string) $this->o['name'] : ( $headers['Name'] ? $headers['Name'] : $this->slug );
			$this->version  = $this->o['version'] ? (string) $this->o['version'] : $headers['Version'];
		}
		if ( ! $this->version ) {
			throw new \InvalidArgumentException( 'purple: set version, or add a Version header to your plugin or theme.' );
		}
		$this->id = sanitize_key( $this->slug );
		if ( null === $this->o['network'] ) {
			$this->network = is_multisite() && 'plugin' === $this->type && $this->network_active();
		} else {
			$this->network = is_multisite() && (bool) $this->o['network'];
		}
	}

	private function network_active() {
		$active = get_site_option( 'active_sitewide_plugins', array() );
		return is_array( $active ) && isset( $active[ $this->basename ] );
	}

	public function client() {
		if ( null === $this->client ) {
			$url          = $this->network ? network_home_url() : home_url();
			$site         = strtolower( untrailingslashit( preg_replace( '#^[a-z][a-z0-9+.-]*://#i', '', (string) $url ) ) );
			$this->client = new Client(
				array(
					'product_id'    => $this->o['product_id'],
					'public_keys'   => (array) $this->o['public_keys'],
					'app_version'   => $this->version,
					'api_base'      => $this->o['api_base'],
					'machine_id'    => 'wordpress:' . $site,
					'instance_name' => $site,
					'timeout'       => $this->o['timeout'],
					'managed_key'   => $this->managed_key(),
					'anti_debug'    => (bool) $this->o['anti_debug'],
				),
				new OptionStore( 'purple_license_' . $this->id, $this->network ),
				array( __CLASS__, 'http' ),
				null
			);
		}
		return $this->client;
	}

	public static function http( $url, array $body, $timeout ) {
		$response = wp_remote_post(
			$url,
			array(
				'timeout'     => $timeout,
				'redirection' => 2,
				'headers'     => array(
					'Content-Type' => 'application/json',
					'Accept'       => 'application/json',
					'User-Agent'   => 'purple-wordpress/' . Client::VERSION . ' WordPress/' . get_bloginfo( 'version' ),
				),
				'body'        => wp_json_encode( $body ),
				'data_format' => 'body',
			)
		);
		if ( is_wp_error( $response ) ) {
			return null;
		}
		$json = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $json ) ) {
			return null;
		}
		return array(
			'status' => (int) wp_remote_retrieve_response_code( $response ),
			'json'   => $json,
		);
	}

	private function managed_key() {
		$name = $this->o['key_constant'] ? (string) $this->o['key_constant'] : strtoupper( preg_replace( '/[^A-Za-z0-9]+/', '_', $this->slug ) ) . '_LICENSE_KEY';
		return defined( $name ) && is_string( constant( $name ) ) ? trim( constant( $name ) ) : '';
	}

	public function slug() {
		return $this->slug;
	}

	public function name() {
		return $this->name;
	}

	public function version() {
		return $this->version;
	}

	public function state() {
		if ( null === $this->state ) {
			$this->state = $this->client()->status();
		}
		return $this->state;
	}

	public function is_valid() {
		$state = $this->state();
		return $state['valid'];
	}

	public function license() {
		$state = $this->state();
		return $state['license'];
	}

	public function has_feature( $code ) {
		return $this->client()->has_feature( $code );
	}

	public function check_feature( $code ) {
		return $this->client()->check_feature( $code );
	}

	public function verify( $feature = null ) {
		return $this->client()->verify( $feature );
	}

	public function checkpoint( $name, $feature = null ) {
		return $this->client()->checkpoint( $name, $feature );
	}

	public static function debugger_attached() {
		return Client::debugger_attached();
	}

	public function features() {
		return $this->client()->features();
	}

	public function bundle() {
		return $this->client()->bundle();
	}

	public function protected_value( $name ) {
		return $this->client()->protected_value( $name );
	}

	public function activate( $key ) {
		$state = $this->client()->activate( $key );
		$this->changed();
		return $state;
	}

	public function check() {
		$state = $this->client()->check();
		$this->changed();
		return $state;
	}

	public function deactivate() {
		$result = $this->client()->deactivate();
		$this->changed();
		return $result;
	}

	public function start_trial() {
		$state = $this->client()->start_trial();
		$this->changed();
		return $state;
	}

	private function changed() {
		$this->state = null;
		$this->forget_update();
		do_action( 'purple_license_changed', $this->slug, $this );
	}

	private function hook_name( $what ) {
		return 'purple_' . $what . '_' . $this->id;
	}

	private function hook() {
		add_action( $this->hook_name( 'check' ), array( $this, 'scheduled_check' ) );
		add_action( 'init', array( $this, 'schedule' ) );
		add_action( 'admin_init', array( $this, 'admin_init' ) );
		add_action( 'admin_post_' . $this->hook_name( 'license' ), array( $this, 'handle_form' ) );
		$menu = $this->o['menu'];
		if ( false !== $menu ) {
			add_action( $this->network ? 'network_admin_menu' : 'admin_menu', array( $this, 'add_menu' ) );
		}
		if ( 'plugin' === $this->type ) {
			register_deactivation_hook( $this->file, array( $this, 'unschedule' ) );
			add_filter( ( $this->network ? 'network_admin_' : '' ) . 'plugin_action_links_' . $this->basename, array( $this, 'action_links' ) );
			add_action( 'after_plugin_row_' . $this->basename, array( $this, 'plugin_row' ), 10, 2 );
		} else {
			add_action( 'switch_theme', array( $this, 'unschedule' ) );
		}
		if ( $this->o['updates'] ) {
			if ( 'plugin' === $this->type ) {
				add_filter( 'pre_set_site_transient_update_plugins', array( $this, 'plugin_updates' ) );
				add_filter( 'site_transient_update_plugins', array( $this, 'listed_plugin' ) );
				add_filter( 'plugins_api', array( $this, 'plugin_info' ), 10, 3 );
			} else {
				add_filter( 'pre_set_site_transient_update_themes', array( $this, 'theme_updates' ) );
				add_filter( 'site_transient_update_themes', array( $this, 'listed_theme' ) );
			}
			add_filter( 'upgrader_pre_download', array( $this, 'pre_download' ), 10, 4 );
			add_filter( 'upgrader_source_selection', array( $this, 'source_selection' ), 10, 4 );
			add_action( 'upgrader_process_complete', array( $this, 'forget_update' ) );
		}
	}

	public function schedule() {
		if ( ! wp_next_scheduled( $this->hook_name( 'check' ) ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', $this->hook_name( 'check' ) );
		}
	}

	public function unschedule() {
		wp_clear_scheduled_hook( $this->hook_name( 'check' ) );
	}

	private function auto_update_item() {
		return 'plugin' === $this->type ? $this->basename : $this->slug;
	}

	private function default_auto_updates() {
		if ( ! $this->o['auto_updates'] || ! $this->o['updates'] ) {
			return;
		}
		$done = $this->hook_name( 'auto_updates' );
		if ( get_site_option( $done ) ) {
			return;
		}
		$option = 'plugin' === $this->type ? 'auto_update_plugins' : 'auto_update_themes';
		$items  = (array) get_site_option( $option, array() );
		if ( ! in_array( $this->auto_update_item(), $items, true ) ) {
			$items[] = $this->auto_update_item();
			update_site_option( $option, $items );
		}
		update_site_option( $done, 1 );
	}

	public function scheduled_check() {
		$this->check();
	}

	public function admin_init() {
		$this->default_auto_updates();
		if ( wp_doing_ajax() || '' === $this->managed_key() ) {
			return;
		}
		$saved = $this->client()->load();
		if ( $saved['license_key'] === $this->managed_key() ) {
			return;
		}
		$tried = get_transient( $this->hook_name( 'managed' ) );
		if ( $tried === md5( $this->managed_key() ) ) {
			return;
		}
		set_transient( $this->hook_name( 'managed' ), md5( $this->managed_key() ), DAY_IN_SECONDS );
		$this->check();
	}

	private function capability() {
		if ( $this->o['capability'] ) {
			return (string) $this->o['capability'];
		}
		return $this->network ? 'manage_network_options' : 'manage_options';
	}

	private function menu() {
		$menu = is_array( $this->o['menu'] ) ? $this->o['menu'] : array();
		return array_merge(
			array(
				'parent' => $this->network ? 'settings.php' : ( 'theme' === $this->type ? 'themes.php' : 'options-general.php' ),
				'title'  => sprintf( '%s License', $this->name ),
				'label'  => null,
				'slug'   => $this->slug . '-license',
			),
			$menu
		);
	}

	public function page_url() {
		$menu = $this->menu();
		if ( false === $this->o['menu'] ) {
			return isset( $this->o['page_url'] ) ? (string) $this->o['page_url'] : '';
		}
		$parent = false !== strpos( (string) $menu['parent'], '.php' ) ? (string) $menu['parent'] : 'admin.php';
		return add_query_arg( 'page', $menu['slug'], $this->network ? network_admin_url( $parent ) : admin_url( $parent ) );
	}

	public function add_menu() {
		$menu = $this->menu();
		add_submenu_page( $menu['parent'], $menu['title'], $menu['label'] ? $menu['label'] : $menu['title'], $this->capability(), $menu['slug'], array( $this, 'render_page' ) );
	}

	public function action_links( $links ) {
		$url = $this->page_url();
		if ( $url && current_user_can( $this->capability() ) ) {
			array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'License', 'usepurple' ) . '</a>' );
		}
		return $links;
	}

	public function plugin_row( $file, $data ) {
		if ( ! current_user_can( $this->capability() ) || ( is_multisite() && $this->network && ! is_network_admin() ) ) {
			return;
		}
		$state   = $this->state();
		$cached  = $this->cached_update();
		$message = '';
		if ( ! $state['valid'] ) {
			$message = $this->reason_text( $state );
		} elseif ( $cached && ! empty( $cached['blocked']['message'] ) ) {
			$message = $cached['blocked']['message'];
		}
		if ( '' === $message ) {
			return;
		}
		$url     = $this->page_url();
		$columns = function_exists( 'wp_is_auto_update_enabled_for_type' ) && wp_is_auto_update_enabled_for_type( 'plugin' ) ? 4 : 3;
		printf(
			'<tr class="plugin-update-tr active"><td colspan="%d" class="plugin-update colspanchange"><div class="update-message notice inline notice-warning notice-alt"><p>%s%s</p></div></td></tr>',
			(int) $columns,
			esc_html( $message ),
			$url ? ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Manage license', 'usepurple' ) . '</a>' : ''
		);
	}

	public function reason_text( array $state ) {
		if ( ! empty( $state['message'] ) ) {
			return (string) $state['message'];
		}
		$texts = array(
			'no_license'       => __( 'Enter your license key to get updates and the premium features.', 'usepurple' ),
			'not_activated'    => __( 'This site isn’t activated. Enter your license key again.', 'usepurple' ),
			'expired'          => __( 'Your license has expired. Renew it to keep getting updates.', 'usepurple' ),
			'disabled'         => __( 'This license was suspended. Contact the seller.', 'usepurple' ),
			'wrong_product'    => __( 'This license key is for a different product.', 'usepurple' ),
			'wrong_device'     => __( 'This site’s address changed since the license was activated. Activate it again for this address.', 'usepurple' ),
			'offline_too_long' => __( 'The license couldn’t be checked for a while. Click Check now.', 'usepurple' ),
			'clock_changed'    => __( 'This server’s clock looks wrong. Fix the time, then click Check now.', 'usepurple' ),
			'bad_signature'    => __( 'The license couldn’t be verified. Click Check now.', 'usepurple' ),
			'no_seats'         => __( 'Every seat on this license is in use.', 'usepurple' ),
			'wrong_version'    => __( 'This license is for another major version.', 'usepurple' ),
			'no_launches'      => __( 'This license has no launches left.', 'usepurple' ),
			'activation_limit' => __( 'This license is active on as many sites as it allows. Deactivate it on another site first.', 'usepurple' ),
			'tampered'         => __( 'This copy was modified, so the license can’t be used with it.', 'usepurple' ),
			'vm_limit'         => __( 'This license can’t be used on this server.', 'usepurple' ),
			'server'           => __( 'The license server said no. Try again later.', 'usepurple' ),
		);
		return isset( $texts[ $state['reason'] ] ) ? $texts[ $state['reason'] ] : $texts['server'];
	}

	private function notice_key() {
		return $this->hook_name( 'notice' ) . '_' . get_current_user_id();
	}

	public function handle_form() {
		if ( ! current_user_can( $this->capability() ) ) {
			wp_die( esc_html__( 'You aren’t allowed to manage this license.', 'usepurple' ), 403 );
		}
		check_admin_referer( $this->hook_name( 'license' ) );
		$do     = isset( $_POST['purple_do'] ) ? sanitize_key( wp_unslash( $_POST['purple_do'] ) ) : '';
		$notice = null;
		switch ( $do ) {
			case 'activate':
				$key    = isset( $_POST['purple_key'] ) ? sanitize_text_field( wp_unslash( $_POST['purple_key'] ) ) : '';
				$state  = $this->activate( $key );
				$notice = $state['valid'] ? array( 'success', __( 'License activated on this site.', 'usepurple' ) ) : array( 'error', $this->reason_text( $state ) );
				break;
			case 'deactivate':
				$result = $this->deactivate();
				$notice = $result['ok'] ? array( 'success', __( 'License deactivated on this site. Its seat is free for another site.', 'usepurple' ) ) : array( 'error', (string) $result['message'] );
				break;
			case 'check':
				$state  = $this->check();
				if ( $state['valid'] && ! empty( $state['offline'] ) ) {
					$notice = array( 'warning', __( 'Couldn’t reach the license server, so this site is using its last check. The license is still active.', 'usepurple' ) );
				} else {
					$notice = $state['valid'] ? array( 'success', __( 'License checked: it’s active.', 'usepurple' ) ) : array( 'error', $this->reason_text( $state ) );
				}
				break;
			case 'trial':
				$state  = $this->start_trial();
				$notice = $state['valid'] ? array( 'success', __( 'Your free trial is on.', 'usepurple' ) ) : array( 'error', $this->reason_text( $state ) );
				break;
			case 'beta':
				$this->client()->set_beta( ! empty( $_POST['purple_beta'] ) );
				$this->forget_update();
				$notice = array( 'success', __( 'Saved.', 'usepurple' ) );
				break;
		}
		if ( $notice ) {
			set_transient( $this->notice_key(), $notice, MINUTE_IN_SECONDS );
		}
		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : $this->page_url() );
		exit;
	}

	public function render_page() {
		echo '<div class="wrap"><h1>' . esc_html( $this->menu()['title'] ) . '</h1>';
		$this->render_form();
		echo '</div>';
	}

	private function date_text( $iso ) {
		$t = is_string( $iso ) ? strtotime( $iso ) : false;
		return false === $t ? '' : date_i18n( get_option( 'date_format' ), $t );
	}

	public function render_form() {
		if ( ! current_user_can( $this->capability() ) ) {
			return;
		}
		$notice = get_transient( $this->notice_key() );
		if ( is_array( $notice ) && 2 === count( $notice ) ) {
			delete_transient( $this->notice_key() );
			printf( '<div class="notice notice-%s inline"><p>%s</p></div>', in_array( $notice[0], array( 'success', 'warning' ), true ) ? $notice[0] : 'error', esc_html( $notice[1] ) );
		}
		$state   = $this->state();
		$saved   = $this->client()->load();
		$license = is_array( $state['license'] ) ? $state['license'] : array();
		$key     = (string) $saved['license_key'];
		$action  = $this->network ? network_admin_url( 'admin-post.php' ) : admin_url( 'admin-post.php' );
		$button  = function ( $do, $label, $class = 'button' ) {
			printf( '<button type="submit" name="purple_do" value="%s" class="%s">%s</button> ', esc_attr( $do ), esc_attr( $class ), esc_html( $label ) );
		};
		echo '<form method="post" action="' . esc_url( $action ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $this->hook_name( 'license' ) ) . '">';
		wp_nonce_field( $this->hook_name( 'license' ) );
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row">' . esc_html__( 'Status', 'usepurple' ) . '</th><td>';
		if ( $state['valid'] ) {
			$parts = array();
			if ( ! empty( $license['trial'] ) ) {
				$parts[] = __( 'Free trial', 'usepurple' );
			} elseif ( ! empty( $license['tier'] ) ) {
				$parts[] = (string) $license['tier'];
			}
			if ( ! empty( $license['bundle']['name'] ) && is_string( $license['bundle']['name'] ) ) {
				$parts[] = sprintf( __( 'part of %s', 'usepurple' ), $license['bundle']['name'] );
			}
			if ( ! empty( $license['expires_at'] ) ) {
				$parts[] = sprintf( __( 'until %s', 'usepurple' ), $this->date_text( $license['expires_at'] ) );
			}
			if ( isset( $license['activation_limit'] ) && null !== $license['activation_limit'] ) {
				$parts[] = sprintf( __( '%1$d of %2$d sites', 'usepurple' ), (int) $license['activation_usage'], (int) $license['activation_limit'] );
			}
			echo '<strong style="color:#008a20">' . esc_html__( 'Active', 'usepurple' ) . '</strong>';
			if ( $parts ) {
				echo ' &middot; ' . esc_html( implode( ' · ', $parts ) );
			}
		} else {
			echo '<strong>' . esc_html__( 'Not active', 'usepurple' ) . '</strong><p class="description">' . esc_html( $this->reason_text( $state ) ) . '</p>';
		}
		echo '</td></tr>';
		echo '<tr><th scope="row"><label for="purple-key-' . esc_attr( $this->id ) . '">' . esc_html__( 'License key', 'usepurple' ) . '</label></th><td>';
		if ( $key && $saved['instance_id'] ) {
			$shown = strlen( $key ) > 8 ? str_repeat( '•', 8 ) . substr( $key, -5 ) : $key;
			echo '<code>' . esc_html( $shown ) . '</code><p style="margin-top:10px">';
			$button( 'check', __( 'Check now', 'usepurple' ) );
			$button( 'deactivate', __( 'Deactivate on this site', 'usepurple' ) );
			echo '</p>';
		} else {
			echo '<input type="text" class="regular-text code" id="purple-key-' . esc_attr( $this->id ) . '" name="purple_key" value="' . esc_attr( $key ) . '" autocomplete="off" spellcheck="false"> ';
			$button( 'activate', __( 'Activate', 'usepurple' ), 'button button-primary' );
			if ( $this->o['trial'] && empty( $license['trial'] ) ) {
				$button( 'trial', __( 'Start free trial', 'usepurple' ) );
			}
		}
		echo '</td></tr>';
		$cached = $this->cached_update();
		if ( $this->o['beta'] && $cached && $cached['beta_allowed'] ) {
			echo '<tr><th scope="row">' . esc_html__( 'Beta versions', 'usepurple' ) . '</th><td><label><input type="checkbox" name="purple_beta" value="1"' . checked( $this->client()->beta(), true, false ) . '> ' . esc_html__( 'Get beta versions as updates', 'usepurple' ) . '</label> ';
			$button( 'beta', __( 'Save', 'usepurple' ) );
			echo '</td></tr>';
		}
		if ( $cached && ! empty( $cached['blocked']['message'] ) ) {
			echo '<tr><th scope="row">' . esc_html__( 'Updates', 'usepurple' ) . '</th><td>' . esc_html( sprintf( __( 'Version %s is out.', 'usepurple' ), $cached['blocked']['version'] ) ) . ' ' . esc_html( $cached['blocked']['message'] ) . '</td></tr>';
		}
		echo '</tbody></table></form>';
	}

	private function update_key() {
		return $this->hook_name( 'update' );
	}

	private function cached_update() {
		$cached = get_site_transient( $this->update_key() );
		if ( ! is_array( $cached ) || ! isset( $cached['for'], $cached['result'] ) || $cached['for'] !== $this->update_fingerprint() ) {
			return null;
		}
		return $cached['result'];
	}

	private function update_fingerprint() {
		$saved = $this->client()->load();
		return md5( $this->o['product_id'] . '|' . $this->client()->api_base() . '|' . $this->version . '|' . ( $saved['beta'] ? 'beta' : 'stable' ) . '|' . (string) $saved['license_key'] . '|' . (string) $saved['instance_id'] . '|' . get_bloginfo( 'version' ) );
	}

	public function forget_update() {
		delete_site_transient( $this->update_key() );
	}

	public function update_check( $fresh = false ) {
		if ( ! $fresh ) {
			$cached = $this->cached_update();
			if ( null !== $cached ) {
				return $cached;
			}
		}
		$result = $this->client()->check_for_updates( array( 'os_version' => get_bloginfo( 'version' ) ) );
		$keep   = null === $result['error'] || $result['needs_license'] ? self::UPDATE_CACHE : HOUR_IN_SECONDS;
		$value  = array(
			'for'    => $this->update_fingerprint(),
			'result' => $result,
		);
		set_site_transient( $this->update_key(), $value, $keep );
		return $result;
	}

	private function forced_check() {
		if ( $this->forced || ! is_admin() || ! isset( $_GET['force-check'] ) || ! current_user_can( 'plugin' === $this->type ? 'update_plugins' : 'update_themes' ) ) {
			return false;
		}
		global $pagenow;
		if ( 'update-core.php' !== $pagenow ) {
			return false;
		}
		$this->forced = true;
		return true;
	}

	public function installed_version( $transient = null ) {
		$key = 'plugin' === $this->type ? $this->basename : $this->slug;
		if ( is_object( $transient ) && ! empty( $transient->checked[ $key ] ) ) {
			return (string) $transient->checked[ $key ];
		}
		$file = 'plugin' === $this->type ? $this->file : trailingslashit( get_theme_root( $this->slug ) ) . $this->slug . '/style.css';
		if ( is_file( $file ) ) {
			$headers = get_file_data( $file, array( 'Version' => 'Version' ) );
			if ( '' !== $headers['Version'] ) {
				return $headers['Version'];
			}
		}
		return $this->version;
	}

	private function offer( array $result, $installed = null ) {
		$installed = null === $installed ? $this->installed_version() : $installed;
		if ( empty( $result['available'] ) || empty( $result['update']['version'] ) || Client::compare_versions( $result['update']['version'], $installed ) <= 0 ) {
			return null;
		}
		return $result['update'];
	}

	private function package( $update ) {
		if ( ! $update || empty( $update['file'] ) || 'manual' === $update['install'] ) {
			return '';
		}
		return $update['file']['url'];
	}

	public function art( $kind ) {
		if ( 'plugin' !== $this->type || ! in_array( $kind, array( 'icons', 'banners' ), true ) ) {
			return array();
		}
		$given = $this->o[ $kind ];
		if ( is_array( $given ) ) {
			return array_filter( array_map( 'strval', $given ) );
		}
		if ( false === $given || '.' === dirname( $this->basename ) ) {
			return array();
		}
		$names = 'icons' === $kind
			? array(
				'svg' => array( 'icon.svg' ),
				'2x'  => array( 'icon-256x256.png', 'icon-256x256.jpg' ),
				'1x'  => array( 'icon-128x128.png', 'icon-128x128.jpg' ),
			)
			: array(
				'high' => array( 'banner-1544x500.png', 'banner-1544x500.jpg' ),
				'low'  => array( 'banner-772x250.png', 'banner-772x250.jpg' ),
			);
		$found = array();
		foreach ( $names as $size => $files ) {
			foreach ( $files as $file ) {
				if ( is_file( dirname( $this->file ) . '/assets/' . $file ) ) {
					$found[ $size ] = plugins_url( 'assets/' . $file, $this->file );
					break;
				}
			}
		}
		return $found;
	}

	private function plugin_item( $update, $installed ) {
		$item = array(
			'id'           => $this->o['product_id'],
			'slug'         => $this->slug,
			'plugin'       => $this->basename,
			'new_version'  => $update ? $update['version'] : $installed,
			'url'          => $update && $update['page_url'] ? $update['page_url'] : '',
			'package'      => $this->package( $update ),
			'icons'        => $this->art( 'icons' ),
			'banners'      => $this->art( 'banners' ),
			'banners_rtl'  => array(),
			'tested'       => '',
			'requires'     => $update && $update['file'] && $update['file']['min_os'] ? $update['file']['min_os'] : '',
			'requires_php' => '',
		);
		if ( $update && $update['critical'] ) {
			$item['upgrade_notice'] = __( 'This update is required.', 'usepurple' );
		}
		return (object) $item;
	}

	private function theme_item( $update, $installed ) {
		return array(
			'theme'        => $this->slug,
			'new_version'  => $update ? $update['version'] : $installed,
			'url'          => $update && $update['page_url'] ? $update['page_url'] : '',
			'package'      => $this->package( $update ),
			'requires'     => $update && $update['file'] && $update['file']['min_os'] ? $update['file']['min_os'] : '',
			'requires_php' => '',
		);
	}

	private function place( $transient, $key, $item, $update ) {
		$list  = $update ? 'response' : 'no_update';
		$other = $update ? 'no_update' : 'response';
		if ( ! isset( $transient->$list ) || ! is_array( $transient->$list ) ) {
			$transient->$list = array();
		}
		$transient->{$list}[ $key ] = $item;
		if ( isset( $transient->{$other}[ $key ] ) ) {
			unset( $transient->{$other}[ $key ] );
		}
		return $transient;
	}

	private function refresh( $transient, $key, $fresh ) {
		if ( ! is_object( $transient ) ) {
			return $transient;
		}
		$installed = $this->installed_version( $transient );
		$forced = $this->forced_check();
		if ( $fresh || $forced ) {
			$update = $this->offer( $this->update_check( $forced ), $installed );
		} else {
			$cached = $this->cached_update();
			$update = $cached ? $this->offer( $cached, $installed ) : null;
			if ( ! $update ) {
				$listed = isset( $transient->response[ $key ] ) ? $transient->response[ $key ] : null;
				if ( null === $listed && isset( $transient->no_update[ $key ] ) ) {
					return $transient;
				}
				if ( null !== $listed ) {
					$version = is_object( $listed ) ? $listed->new_version : ( isset( $listed['new_version'] ) ? $listed['new_version'] : '' );
					if ( Client::compare_versions( (string) $version, $installed ) > 0 ) {
						return $transient;
					}
				}
			}
		}
		$item = 'plugin' === $this->type ? $this->plugin_item( $update, $installed ) : $this->theme_item( $update, $installed );
		return $this->place( $transient, $key, $item, $update );
	}

	public function plugin_updates( $transient ) {
		return $this->refresh( $transient, $this->basename, true );
	}

	public function theme_updates( $transient ) {
		return $this->refresh( $transient, $this->slug, true );
	}

	public function listed_plugin( $transient ) {
		return $this->refresh( $transient, $this->basename, false );
	}

	public function listed_theme( $transient ) {
		return $this->refresh( $transient, $this->slug, false );
	}

	public function plugin_info( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || ! is_object( $args ) || ! isset( $args->slug ) || $args->slug !== $this->slug ) {
			return $result;
		}
		$check  = $this->update_check();
		$update = $this->offer( $check );
		$notes  = $update ? $update['notes_html'] : '';
		return (object) array(
			'name'          => $this->name,
			'slug'          => $this->slug,
			'version'       => $update ? $update['version'] : $this->installed_version(),
			'homepage'      => $update && $update['page_url'] ? $update['page_url'] : '',
			'requires'      => $update && $update['file'] && $update['file']['min_os'] ? $update['file']['min_os'] : '',
			'last_updated'  => $update && $update['released_at'] ? $update['released_at'] : '',
			'download_link' => $update && $update['file'] ? $update['file']['url'] : '',
			'sections'      => array(
				'changelog' => '' !== $notes ? wp_kses_post( $notes ) : esc_html__( 'You have the newest version.', 'usepurple' ),
			),
			'banners'       => $this->art( 'banners' ),
			'icons'         => $this->art( 'icons' ),
		);
	}

	private function is_ours( $hook_extra ) {
		if ( ! is_array( $hook_extra ) ) {
			return false;
		}
		if ( 'plugin' === $this->type ) {
			return isset( $hook_extra['plugin'] ) && $hook_extra['plugin'] === $this->basename;
		}
		return isset( $hook_extra['theme'] ) && $hook_extra['theme'] === $this->slug;
	}

	public function pre_download( $reply, $package, $upgrader = null, $hook_extra = array() ) {
		if ( false !== $reply || ! is_string( $package ) || '' === $package ) {
			return $reply;
		}
		$cached = $this->cached_update();
		$known  = $cached && ! empty( $cached['update']['file']['url'] ) && $cached['update']['file']['url'] === $package;
		if ( ! $this->is_ours( $hook_extra ) && ! $known ) {
			return $reply;
		}
		if ( 0 !== strpos( $package, $this->client()->api_base() . '/v1/updates/download/' ) ) {
			return $reply;
		}
		$update = $this->offer( $this->update_check( true ) );
		if ( ! $update || empty( $update['file']['url'] ) ) {
			return new \WP_Error( 'purple_no_update', __( 'This update isn’t available for this license anymore.', 'usepurple' ) );
		}
		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$path = download_url( $update['file']['url'], 300 );
		if ( is_wp_error( $path ) ) {
			return $path;
		}
		if ( $update['file']['sha256'] && ! hash_equals( $update['file']['sha256'], (string) hash_file( 'sha256', $path ) ) ) {
			wp_delete_file( $path );
			return new \WP_Error( 'purple_checksum', __( 'The downloaded update doesn’t match its checksum, so it wasn’t installed. Try again.', 'usepurple' ) );
		}
		return $path;
	}

	public function source_selection( $source, $remote_source, $upgrader = null, $hook_extra = array() ) {
		global $wp_filesystem;
		if ( is_wp_error( $source ) || ! $this->is_ours( $hook_extra ) || ! $wp_filesystem ) {
			return $source;
		}
		$folder = basename( untrailingslashit( $source ) );
		if ( $folder === $this->slug ) {
			return $source;
		}
		$target = trailingslashit( $remote_source ) . $this->slug . '/';
		if ( $wp_filesystem->exists( $target ) || ! $wp_filesystem->move( untrailingslashit( $source ), untrailingslashit( $target ) ) ) {
			return $source;
		}
		return $target;
	}
}
