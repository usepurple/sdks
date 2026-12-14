<?php

namespace UsePurple\WordPress;

defined( 'ABSPATH' ) || exit;

interface Store {
	public function read();

	public function write( array $state );

	public function remove();
}

final class MemoryStore implements Store {
	private $state = null;

	public function read() {
		return $this->state;
	}

	public function write( array $state ) {
		$this->state = $state;
	}

	public function remove() {
		$this->state = null;
	}
}

final class OptionStore implements Store {
	private $name;
	private $network;

	public function __construct( $name, $network = false ) {
		$this->name    = $name;
		$this->network = $network;
	}

	public function read() {
		$value = $this->network ? get_site_option( $this->name, null ) : get_option( $this->name, null );
		return is_array( $value ) ? $value : null;
	}

	public function write( array $state ) {
		if ( $this->network ) {
			update_site_option( $this->name, $state );
		} else {
			update_option( $this->name, $state, false );
		}
	}

	public function remove() {
		if ( $this->network ) {
			delete_site_option( $this->name );
		} else {
			delete_option( $this->name );
		}
	}
}
