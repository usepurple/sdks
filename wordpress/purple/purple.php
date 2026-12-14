<?php

defined( 'ABSPATH' ) || exit;

if ( ! class_exists( 'UsePurple\WordPress\License', false ) ) {
	require_once __DIR__ . '/src/Store.php';
	require_once __DIR__ . '/src/Client.php';
	require_once __DIR__ . '/src/License.php';
}
