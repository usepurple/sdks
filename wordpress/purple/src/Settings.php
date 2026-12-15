<?php

namespace UsePurple\WordPress;

defined( 'ABSPATH' ) || exit;

final class Settings {
	const OPTION = 'purple_licensing';
	const PAGE   = 'licensing-by-purple';
	const ACTION = 'purple_licensing';

	private static $instance = null;

	private $file;
	private $basename;
	private $network;
	private $license = null;
	private $skipped = null;
	private $problem = null;

	public static function boot( $file ) {
		if ( null === self::$instance ) {
			self::$instance = new self( $file );
		}
		return self::$instance;
	}

	public static function instance() {
		return self::$instance;
	}

	public static function constants() {
		return array(
			'product_id'  => 'PURPLE_PRODUCT_ID',
			'public_keys' => 'PURPLE_PUBLIC_KEY',
			'api_base'    => 'PURPLE_API_BASE',
		);
	}

	private function __construct( $file ) {
		$this->file     = wp_normalize_path( (string) $file );
		$this->basename = plugin_basename( $this->file );
		$active         = is_multisite() ? get_site_option( 'active_sitewide_plugins', array() ) : array();
		$this->network  = is_array( $active ) && isset( $active[ $this->basename ] );
		add_action( 'after_setup_theme', array( $this, 'register' ), 100 );
		add_action( $this->network ? 'network_admin_menu' : 'admin_menu', array( $this, 'add_menu' ) );
		add_action( 'admin_post_' . self::ACTION, array( $this, 'save' ) );
		add_filter( ( $this->network ? 'network_admin_' : '' ) . 'plugin_action_links_' . $this->basename, array( $this, 'action_links' ) );
	}

	public function license() {
		return $this->license;
	}

	public function problem() {
		return $this->problem;
	}

	public function skipped() {
		return $this->skipped;
	}

	private function defaults() {
		return array(
			'item'         => '',
			'product_id'   => '',
			'public_keys'  => '',
			'api_base'     => '',
			'updates'      => true,
			'auto_updates' => true,
			'trial'        => false,
			'beta'         => false,
		);
	}

	private function stored() {
		$saved = $this->network ? get_site_option( self::OPTION, array() ) : get_option( self::OPTION, array() );
		return array_merge( $this->defaults(), is_array( $saved ) ? $saved : array() );
	}

	public function settings() {
		$settings = $this->stored();
		foreach ( self::constants() as $field => $name ) {
			if ( defined( $name ) ) {
				$settings[ $field ] = is_array( constant( $name ) ) ? implode( "\n", constant( $name ) ) : (string) constant( $name );
			}
		}
		return $settings;
	}

	private function locked( $field ) {
		$constants = self::constants();
		return isset( $constants[ $field ] ) && defined( $constants[ $field ] );
	}

	public static function keys( $text ) {
		return array_values( array_filter( array_map( 'trim', preg_split( '/[\s,]+/', (string) $text ) ) ) );
	}

	private function capability() {
		return $this->network ? 'manage_network_options' : 'manage_options';
	}

	public function page_url() {
		return add_query_arg( 'page', self::PAGE, $this->network ? network_admin_url( 'settings.php' ) : admin_url( 'options-general.php' ) );
	}

	private function find( $item ) {
		$item = (string) $item;
		if ( 0 === strpos( $item, 'plugin:' ) ) {
			$basename = substr( $item, 7 );
			if ( '' === $basename || $basename === $this->basename || 0 !== validate_file( $basename ) ) {
				return null;
			}
			$file = wp_normalize_path( WP_PLUGIN_DIR . '/' . $basename );
			if ( ! is_file( $file ) ) {
				return null;
			}
			$dir = dirname( $basename );
			return array(
				'type' => 'plugin',
				'file' => $file,
				'slug' => '.' === $dir ? basename( $basename, '.php' ) : $dir,
			);
		}
		if ( 0 === strpos( $item, 'theme:' ) ) {
			$slug  = substr( $item, 6 );
			$theme = '' === $slug ? null : wp_get_theme( $slug );
			if ( ! $theme || ! $theme->exists() ) {
				return null;
			}
			return array(
				'type' => 'theme',
				'file' => wp_normalize_path( $theme->get_stylesheet_directory() ),
				'slug' => $slug,
			);
		}
		return null;
	}

	public function register() {
		$this->license = null;
		$this->skipped = null;
		$this->problem = null;
		$settings      = $this->settings();
		if ( '' === $settings['item'] ) {
			return;
		}
		$found = $this->find( $settings['item'] );
		if ( ! $found ) {
			$this->problem = __( 'The plugin or theme picked below isn’t installed any more. Pick another one.', 'usepurple' );
			return;
		}
		$own = License::get( $found['slug'] );
		if ( $own ) {
			$this->skipped = $own;
			return;
		}
		if ( '' === trim( $settings['product_id'] ) || ! self::keys( $settings['public_keys'] ) ) {
			$this->problem = __( 'Add the product ID and the public key to connect it to purple.', 'usepurple' );
			return;
		}
		try {
			$this->license = License::register(
				array(
					'product_id'   => trim( $settings['product_id'] ),
					'public_keys'  => self::keys( $settings['public_keys'] ),
					'api_base'     => '' !== trim( $settings['api_base'] ) ? trim( $settings['api_base'] ) : Client::DEFAULT_API,
					'type'         => $found['type'],
					'file'         => $found['file'],
					'menu'         => false,
					'page_url'     => $this->page_url(),
					'capability'   => $this->capability(),
					'network'      => $this->network,
					'updates'      => (bool) $settings['updates'],
					'auto_updates' => (bool) $settings['auto_updates'],
					'trial'        => (bool) $settings['trial'],
					'beta'         => (bool) $settings['beta'],
				)
			);
		} catch ( \InvalidArgumentException $e ) {
			$this->problem = preg_replace( '/^purple: /', '', $e->getMessage() );
		}
	}

	public function add_menu() {
		add_submenu_page( $this->network ? 'settings.php' : 'options-general.php', __( 'Licensing by purple', 'usepurple' ), __( 'Licensing by purple', 'usepurple' ), $this->capability(), self::PAGE, array( $this, 'render' ) );
	}

	public function action_links( $links ) {
		if ( current_user_can( $this->capability() ) ) {
			array_unshift( $links, '<a href="' . esc_url( $this->page_url() ) . '">' . esc_html__( 'Settings', 'usepurple' ) . '</a>' );
		}
		return $links;
	}

	public function choices() {
		$choices = array(
			'plugins' => array(),
			'themes'  => array(),
		);
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $basename => $data ) {
			if ( $basename !== $this->basename ) {
				$choices['plugins'][ 'plugin:' . $basename ] = $data['Name'] ? $data['Name'] : $basename;
			}
		}
		foreach ( wp_get_themes() as $slug => $theme ) {
			$choices['themes'][ 'theme:' . $slug ] = $theme->get( 'Name' ) ? $theme->get( 'Name' ) : $slug;
		}
		asort( $choices['plugins'] );
		asort( $choices['themes'] );
		return $choices;
	}

	private function notice_key() {
		return self::ACTION . '_notice_' . get_current_user_id();
	}

	public function save() {
		if ( ! current_user_can( $this->capability() ) ) {
			wp_die( esc_html__( 'You aren’t allowed to change these settings.', 'usepurple' ), 403 );
		}
		check_admin_referer( self::ACTION );
		$stored  = $this->stored();
		$choices = $this->choices();
		$item    = isset( $_POST['purple_item'] ) ? sanitize_text_field( wp_unslash( $_POST['purple_item'] ) ) : '';
		$next    = array(
			'item'         => isset( $choices['plugins'][ $item ] ) || isset( $choices['themes'][ $item ] ) ? $item : '',
			'product_id'   => isset( $_POST['purple_product_id'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['purple_product_id'] ) ) ) : '',
			'public_keys'  => isset( $_POST['purple_public_keys'] ) ? implode( "\n", self::keys( sanitize_textarea_field( wp_unslash( $_POST['purple_public_keys'] ) ) ) ) : '',
			'api_base'     => isset( $_POST['purple_api_base'] ) ? esc_url_raw( trim( wp_unslash( $_POST['purple_api_base'] ) ), array( 'https', 'http' ) ) : '',
			'updates'      => ! empty( $_POST['purple_updates'] ),
			'auto_updates' => ! empty( $_POST['purple_auto_updates'] ),
			'trial'        => ! empty( $_POST['purple_trial'] ),
			'beta'         => ! empty( $_POST['purple_beta'] ),
		);
		foreach ( array_keys( self::constants() ) as $field ) {
			if ( $this->locked( $field ) ) {
				$next[ $field ] = $stored[ $field ];
			}
		}
		if ( $this->network ) {
			update_site_option( self::OPTION, $next );
		} else {
			update_option( self::OPTION, $next );
		}
		set_transient( $this->notice_key(), __( 'Settings saved.', 'usepurple' ), MINUTE_IN_SECONDS );
		wp_safe_redirect( $this->page_url() );
		exit;
	}

	private function text_field( $field, $label, $help, $placeholder = '' ) {
		$settings = $this->settings();
		$id       = 'purple-' . str_replace( '_', '-', $field );
		echo '<tr><th scope="row"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label></th><td>';
		$locked = $this->locked( $field );
		if ( 'public_keys' === $field ) {
			echo '<textarea class="large-text code" rows="2" id="' . esc_attr( $id ) . '" name="purple_' . esc_attr( $field ) . '" spellcheck="false"' . ( $locked ? ' readonly' : '' ) . '>' . esc_textarea( $settings[ $field ] ) . '</textarea>';
		} else {
			echo '<input type="text" class="regular-text code" id="' . esc_attr( $id ) . '" name="purple_' . esc_attr( $field ) . '" value="' . esc_attr( $settings[ $field ] ) . '" placeholder="' . esc_attr( $placeholder ) . '" autocomplete="off" spellcheck="false"' . ( $locked ? ' readonly' : '' ) . '>';
		}
		if ( $locked ) {
			$constants = self::constants();
			$help      = sprintf( __( 'Set in wp-config.php as %s, so it can’t be changed here.', 'usepurple' ), $constants[ $field ] );
		}
		echo '<p class="description">' . esc_html( $help ) . '</p></td></tr>';
	}

	private function checkbox( $field, $label ) {
		$settings = $this->settings();
		echo '<label><input type="checkbox" name="purple_' . esc_attr( $field ) . '" value="1"' . checked( (bool) $settings[ $field ], true, false ) . '> ' . esc_html( $label ) . '</label><br>';
	}

	public function render() {
		if ( ! current_user_can( $this->capability() ) ) {
			return;
		}
		$settings = $this->settings();
		$choices  = $this->choices();
		echo '<div class="wrap"><h1>' . esc_html__( 'Licensing by purple', 'usepurple' ) . '</h1>';
		echo '<p>' . esc_html__( 'Connect a plugin or theme on this site to your purple product for license keys, free trials and updates.', 'usepurple' ) . '</p>';
		$notice = get_transient( $this->notice_key() );
		if ( is_string( $notice ) && '' !== $notice ) {
			delete_transient( $this->notice_key() );
			echo '<div class="notice notice-success inline"><p>' . esc_html( $notice ) . '</p></div>';
		}
		if ( $this->problem ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html( $this->problem ) . '</p></div>';
		}
		if ( $this->skipped ) {
			$url = $this->skipped->page_url();
			echo '<div class="notice notice-info inline"><p>' . esc_html( sprintf( __( '%s connects to purple in its own code, so its settings below aren’t used.', 'usepurple' ), $this->skipped->name() ) );
			if ( $url ) {
				echo ' <a href="' . esc_url( $url ) . '">' . esc_html__( 'Open its license page', 'usepurple' ) . '</a>';
			}
			echo '</p></div>';
		}
		$action = $this->network ? network_admin_url( 'admin-post.php' ) : admin_url( 'admin-post.php' );
		echo '<form method="post" action="' . esc_url( $action ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '">';
		wp_nonce_field( self::ACTION );
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="purple-item">' . esc_html__( 'Plugin or theme', 'usepurple' ) . '</label></th><td><select id="purple-item" name="purple_item">';
		echo '<option value="">' . esc_html__( 'Choose one', 'usepurple' ) . '</option>';
		foreach ( array(
			'plugins' => __( 'Plugins', 'usepurple' ),
			'themes'  => __( 'Themes', 'usepurple' ),
		) as $group => $label ) {
			if ( ! $choices[ $group ] ) {
				continue;
			}
			echo '<optgroup label="' . esc_attr( $label ) . '">';
			foreach ( $choices[ $group ] as $value => $name ) {
				echo '<option value="' . esc_attr( $value ) . '"' . selected( $settings['item'], $value, false ) . '>' . esc_html( $name ) . '</option>';
			}
			echo '</optgroup>';
		}
		echo '</select><p class="description">' . esc_html__( 'The plugin or theme that purple licenses and updates.', 'usepurple' ) . '</p></td></tr>';
		$this->text_field( 'product_id', __( 'Product ID', 'usepurple' ), __( 'On the product’s page in your purple dashboard. It starts with prod_.', 'usepurple' ), 'prod_' );
		$this->text_field( 'public_keys', __( 'Public key', 'usepurple' ), __( 'In your purple dashboard under Settings, Developers, Signing keys. Put each key on its own line while you rotate keys.', 'usepurple' ) );
		$this->text_field( 'api_base', __( 'Server address', 'usepurple' ), __( 'Leave this empty to use purple’s server.', 'usepurple' ), Client::DEFAULT_API );
		echo '<tr><th scope="row">' . esc_html__( 'Updates', 'usepurple' ) . '</th><td>';
		$this->checkbox( 'updates', __( 'Deliver new versions from purple on the Updates screen', 'usepurple' ) );
		$this->checkbox( 'auto_updates', __( 'Start with automatic updates turned on', 'usepurple' ) );
		$this->checkbox( 'beta', __( 'Let licensed sites choose beta versions', 'usepurple' ) );
		echo '</td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Free trial', 'usepurple' ) . '</th><td>';
		$this->checkbox( 'trial', __( 'Offer a free trial when no license key is entered', 'usepurple' ) );
		echo '</td></tr>';
		echo '</tbody></table>';
		submit_button();
		echo '</form>';
		if ( $this->license ) {
			echo '<h2>' . esc_html( sprintf( __( '%s license', 'usepurple' ), $this->license->name() ) ) . '</h2>';
			$this->license->render_form();
		}
		echo '</div>';
	}
}
