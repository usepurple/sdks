<?php
/**
 * Plugin Name: Licensing by purple
 * Plugin URI: https://usepurple.dev/sdks/wordpress
 * Description: License keys, free trials and updates for WordPress plugins and themes you sell, managed from your purple dashboard.
 * Version: 1.3.0
 * Requires at least: 5.6
 * Requires PHP: 7.4
 * Author: Fuse Labs
 * Author URI: https://usepurple.dev
 * License: MIT
 * Text Domain: usepurple
 */

defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/purple/purple.php';

if ( ! class_exists( 'UsePurple\WordPress\Settings', false ) ) {
	require_once __DIR__ . '/purple/src/Settings.php';
}

UsePurple\WordPress\Settings::boot( __FILE__ );
