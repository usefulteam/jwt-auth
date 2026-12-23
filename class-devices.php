<?php
/**
 * Devices JWT-Auth.
 *
 * @package jwt-auth
 */

namespace JWTAuth;

/**
 * Display the devices connected with token and let remove them in user profile page.
 * Developed by Rodrigo M. Souza https://github.com/pesseba
 */
class Devices {

	/**
	 * Setup action & filter hooks.
	 */
	public function __construct() {

		add_action( 'show_user_profile', array( $this, 'custom_user_profile_fields' ) );
		add_action( 'edit_user_profile', array( $this, 'custom_user_profile_fields' ) );

		add_action( 'wp_ajax_remove_device', array( $this, 'remove_device' ) );
		add_shortcode( 'jwt_auth_devices', array( $this, 'shortcode_jwt_auth_devices' ) );

		add_action( 'profile_update', array( $this, 'profile_update' ), 10, 2 );
		add_action( 'after_password_reset', array( $this, 'after_password_reset' ), 10, 2 );
		add_action( 'wp_set_password', array( $this, 'after_set_password' ), 10, 2 );
		add_action( 'user_register', array( $this, 'after_user_creation' ), 10, 1 );
		
		add_filter( 'jwt_auth_payload', array( $this, 'jwt_auth_payload' ), 10, 2 );
		add_filter( 'jwt_auth_extra_token_check', array( $this, 'check_device_and_pass' ), 10, 4 );
		add_filter( 'rest_request_before_callbacks', array( $this, 'capture_token_request' ), 10, 3 );
	}

	/**
	 * The current request to the token endpoint, if any.
	 *
	 * @var \WP_REST_Request|null
	 */
	private $token_request = null;

	/**
	 * Remembers a request to the token endpoint, so the device can be read
	 * from it in the same way as for the refresh token, whether the client
	 * sent form data or JSON.
	 *
	 * @param mixed            $response The response so far.
	 * @param array            $handler  The route handler.
	 * @param \WP_REST_Request $request  The request.
	 *
	 * @return mixed The response, unchanged.
	 */
	public function capture_token_request( $response, $handler, $request ) {
		if ( $request instanceof \WP_REST_Request && '/jwt-auth/v1/token' === $request->get_route() ) {
			$this->token_request = $request;
		}
		return $response;
	}

	/**
	 * Filter payload to add device and pass.
	 *
	 * @param array   $payload The token's payload.
	 * @param WP_User $user The user who owns the token.
	 *
	 * @return array $payload The modified token's payload.
	 */
	public function jwt_auth_payload( $payload, $user ) {

		if ( $this->token_request ) {
			$current_device = self::get_device_name( $this->token_request->get_param( 'device' ) );
			// Only a login with username and password may add a device. A login
			// with a refresh token must not bring back a device that was removed.
			$may_add_device = null !== $this->token_request->get_param( 'username' ) && null !== $this->token_request->get_param( 'password' );
		} else {
			// A token generated outside the token endpoint, by code that did its own authentication.
			// The value is sanitized by get_device_name().
			$current_device = isset( $_POST['device'] ) ? self::get_device_name( wp_unslash( $_POST['device'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$may_add_device = true;
		}

		// Add device identyfier in user meta if parameter was passed.
		// TODO: considering to use $_SERVER['HTTP_USER_AGENT'] as default value for device in case it is empty.
		if ( ! empty( $current_device ) && $may_add_device ) {
			$all_devices = get_user_meta( $user->ID, 'jwt_auth_device', false );

			if ( empty( $all_devices ) || ! in_array( $current_device, $all_devices, true ) ) {
				$data = array(
					'agent'     => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( $_SERVER['HTTP_USER_AGENT'] ) : '', // phpcs:ignore
					'date'      => current_time( 'mysql' ),
					'is_mobile' => wp_is_mobile(),
				);

				add_user_meta( $user->ID, 'jwt_auth_device', $current_device, false );
				add_user_meta( $user->ID, $this->sanitize_device_key( $current_device ), $data, true );
			}
		}

		// Add a pass if user doesn't have yet.
		$pass = get_user_meta( $user->ID, 'jwt_auth_pass', true );
		$pass = ( empty( $pass ) ) ? $this->refresh_pass( $user->ID ) : $pass;
		$pass = apply_filters( 'jwt_auth_pass', $pass );

		$payload['data']['user']['device'] = $current_device;
		$payload['data']['user']['pass']   = $pass;

		return $payload;
	}

	/**
	 * Filter token validation to check device and pass.
	 *
	 * @param string  $error_msg The failed message.
	 * @param WP_User $user The user who owns the token.
	 * @param string  $token The token.
	 * @param array   $payload The token's payload.
	 *
	 * @return string The error message if failed, empty string if it passes.
	 */
	public function check_device_and_pass( $error_msg, $user, $token, $payload ) {

		// Check if token has device filled.
		if ( ! empty( $payload->data->user->device ) ) {

			$all_devices = get_user_meta( $user->ID, 'jwt_auth_device', false );

			if ( ! is_array( $all_devices ) || ! in_array( $payload->data->user->device, $all_devices, true ) ) {
				return 'device unnabled';
			}
		}

		// Check if user changed the password.
		$pass = get_user_meta( $user->ID, 'jwt_auth_pass', true );

		if ( $payload->data->user->pass !== $pass ) {
			return 'password changed';
		}

		return '';
	}

	/**
	 * Get the name a device is listed under from the device value a client sent.
	 *
	 * @param mixed $device The device value from the request.
	 * @return string The device name, or an empty string if none.
	 */
	public static function get_device_name( $device ) {
		if ( ! is_scalar( $device ) ) {
			return '';
		}
		return self::sanitize_device_name( sanitize_text_field( (string) $device ) );
	}

	/**
	 * Whether a refresh token for a device may be used.
	 *
	 * A refresh token for a named device is valid only while the device is in
	 * the user's list of connected devices.
	 *
	 * @param int    $user_id The user id.
	 * @param string $device  The device value the refresh token is stored under.
	 * @return bool
	 */
	public static function is_refresh_token_device_allowed( $user_id, $device ) {
		$device_name = self::get_device_name( $device );

		if ( '' === $device_name ) {
			return true;
		}

		return in_array( $device_name, get_user_meta( $user_id, 'jwt_auth_device', false ), true );
	}

	/**
	 * Delete the user's refresh tokens that match a condition.
	 *
	 * @param int      $user_id The user id.
	 * @param callable $revoke  Called with the device value of each refresh token; returns true to delete it.
	 * @return bool Whether any refresh token was deleted.
	 */
	public static function revoke_refresh_tokens( $user_id, $revoke ) {
		$user_refresh_tokens = get_user_meta( $user_id, 'jwt_auth_refresh_tokens', true );

		if ( ! is_array( $user_refresh_tokens ) ) {
			return false;
		}

		$revoked = false;
		foreach ( array_keys( $user_refresh_tokens ) as $device ) {
			if ( $revoke( (string) $device ) ) {
				unset( $user_refresh_tokens[ $device ] );
				$revoked = true;
			}
		}

		if ( ! $revoked ) {
			return false;
		}

		if ( $user_refresh_tokens ) {
			update_user_meta( $user_id, 'jwt_auth_refresh_tokens', $user_refresh_tokens );
			update_user_meta( $user_id, 'jwt_auth_refresh_tokens_expires_next', min( wp_list_pluck( $user_refresh_tokens, 'expires' ) ) );
		} else {
			delete_user_meta( $user_id, 'jwt_auth_refresh_tokens' );
			delete_user_meta( $user_id, 'jwt_auth_refresh_tokens_expires_next' );
		}

		return true;
	}

	/**
	 * Log out one of the user's devices.
	 *
	 * Removes the device from the user's connected devices, so its access
	 * tokens are refused, and deletes its refresh tokens. Refresh tokens are
	 * stored under the device value the app sent, so they are matched by the
	 * name the device is listed under. A refresh token stored without a
	 * listed name is matched by its device value alone.
	 *
	 * @param int    $user_id The user id.
	 * @param string $device  The device value the app sent, or the name it is listed under.
	 * @return bool Whether anything was removed.
	 */
	public static function log_out_device( $user_id, $device ) {
		$device      = (string) $device;
		$device_name = self::get_device_name( $device );

		if ( '' === $device_name ) {
			return self::revoke_refresh_tokens(
				$user_id,
				function ( $token_device ) use ( $device ) {
					return $token_device === $device;
				}
			);
		}

		$removed = delete_user_meta( $user_id, 'jwt_auth_device', $device_name );
		if ( $removed ) {
			delete_user_meta( $user_id, self::sanitize_device_key( $device_name ) );
		}

		$revoked = self::revoke_refresh_tokens(
			$user_id,
			function ( $token_device ) use ( $device_name ) {
				return self::get_device_name( $token_device ) === $device_name;
			}
		);

		return $removed || $revoked;
	}

	/**
	 * Delete the user's refresh tokens for devices that are not in their list
	 * of connected devices. Earlier versions left these behind when a device
	 * was removed or the password was changed.
	 *
	 * @param int $user_id The user id.
	 * @return bool Whether any refresh token was deleted.
	 */
	public static function revoke_unlisted_refresh_tokens( $user_id ) {
		return self::revoke_refresh_tokens(
			$user_id,
			function ( $device ) use ( $user_id ) {
				return ! self::is_refresh_token_device_allowed( $user_id, $device );
			}
		);
	}

	/**
	 * Sanitize the device name.
	 *
	 * @param string $device The device name.
	 * @return string The sanitized device name.
	 */
	private static function sanitize_device_name( $device ) {

		$unwanted_chars = array(
			'Š' => 'S',
			'š' => 's',
			'Ž' => 'Z',
			'ž' => 'z',
			'À' => 'A',
			'Á' => 'A',
			'Â' => 'A',
			'Ã' => 'A',
			'Ä' => 'A',
			'Å' => 'A',
			'Æ' => 'A',
			'Ç' => 'C',
			'È' => 'E',
			'É' => 'E',
			'Ê' => 'E',
			'Ë' => 'E',
			'Ì' => 'I',
			'Í' => 'I',
			'Î' => 'I',
			'Ï' => 'I',
			'Ñ' => 'N',
			'Ò' => 'O',
			'Ó' => 'O',
			'Ô' => 'O',
			'Õ' => 'O',
			'Ö' => 'O',
			'Ø' => 'O',
			'Ù' => 'U',
			'Ú' => 'U',
			'Û' => 'U',
			'Ü' => 'U',
			'Ý' => 'Y',
			'Þ' => 'B',
			'ß' => 'Ss',
			'à' => 'a',
			'á' => 'a',
			'â' => 'a',
			'ã' => 'a',
			'ä' => 'a',
			'å' => 'a',
			'æ' => 'a',
			'ç' => 'c',
			'è' => 'e',
			'é' => 'e',
			'ê' => 'e',
			'ë' => 'e',
			'ì' => 'i',
			'í' => 'i',
			'î' => 'i',
			'ï' => 'i',
			'ð' => 'o',
			'ñ' => 'n',
			'ò' => 'o',
			'ó' => 'o',
			'ô' => 'o',
			'õ' => 'o',
			'ö' => 'o',
			'ø' => 'o',
			'ù' => 'u',
			'ú' => 'u',
			'û' => 'u',
			'ý' => 'y',
			'þ' => 'b',
			'ÿ' => 'y',
		);

		$device = strtr( $device, $unwanted_chars );
		$device = preg_replace( '/[^a-z0-9 ]/i', '', $device );

		return $device;
	}

	/**
	 * Sanitize the device key.
	 *
	 * @param string $key The device key.
	 * @return string The sanitized device key.
	 */
	private static function sanitize_device_key( $key ) {
		return 'jwt_auth_device_' . str_replace( ' ', '_', self::sanitize_device_name( $key ) );
	}

	/**
	 * Fires immediately after an existing user is updated.
	 *
	 * @since 2.0.0
	 *
	 * @param int     $user_id       User ID.
	 * @param WP_User $old_user_data Object containing user's data prior to update.
	 */
	public function profile_update( $user_id, $old_user_data ) {

		$user = get_user_by( 'id', $user_id );

		if ( $user->user_pass !== $old_user_data->user_pass ) {

			$this->block_all_tokens( $user_id );
		}
	}

	/**
	 * Fires after the user's password is reset.
	 *
	 * @since 4.4.0
	 *
	 * @param WP_User $user     The user.
	 * @param string  $new_pass New user password.
	 */
	public function after_password_reset( $user, $new_pass ) {

		$this->block_all_tokens( $user->ID );
	}

	/**
	 * Fires after the password is set directly with wp_set_password().
	 *
	 * @since 6.2.0
	 *
	 * @param string $password The plaintext password just set.
	 * @param int    $user_id  The user id.
	 */
	public function after_set_password( $password, $user_id ) {

		$this->block_all_tokens( $user_id );
	}
	
	/**
	 * Fires after the user' is created
	 *
	 * @since 2.0.0
	 *
	 * @param int 		$user_id    The user ID.
	 */
	public function after_user_creation( $user_id ) {
		
		$this->refresh_pass( $user_id );
	}

	/**
	 * Block all access tokens and refresh tokens.
	 *
	 * @param int $user_id The user id.
	 */
	private function block_all_tokens( $user_id ) {

		// Clear devices list with access.
		delete_user_meta( $user_id, 'jwt_auth_device' );

		// Revoke all refresh tokens.
		delete_user_meta( $user_id, 'jwt_auth_refresh_tokens' );
		delete_user_meta( $user_id, 'jwt_auth_refresh_tokens_expires_next' );

		global $wpdb;

		// The device details are stored under one meta key per device (jwt_auth_device_*),
		// which the metadata API cannot delete by prefix. The query is prepared, and the
		// user's meta cache is cleared below.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM $wpdb->usermeta WHERE user_id = %d AND meta_key LIKE %s",
				$user_id,
				$wpdb->esc_like( 'jwt_auth_device_' ) . '%'
			)
		);
		wp_cache_delete( $user_id, 'user_meta' );

		// Add a hash for the new password.
		$this->refresh_pass( $user_id );
	}

	/**
	 * Refresh the pass value in user meta.
	 *
	 * @param int $user_id The user id.
	 */
	private function refresh_pass( $user_id ) {
		$pass = (string) md5( uniqid( wp_rand(), true ));
		if(!empty(update_user_meta( $user_id, 'jwt_auth_pass', $pass ) )){
			return $pass;
		}
		return '';
	}

	// -------------------------------------------------------------------------------------------------------

	/**
	 * Remove the device from token access.
	 */
	public function remove_device() {

		$nonce   = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';
		$device  = isset( $_POST['device'] ) ? self::get_device_name( wp_unslash( $_POST['device'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized by get_device_name().
		$user_id = isset( $_POST['user_id'] ) && is_numeric( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;

		if ( ! wp_verify_nonce( $nonce, 'jwt_auth_remove_device_' . $user_id ) || ! current_user_can( 'edit_user', $user_id ) || '' === $device ) {
			wp_send_json_error();
			wp_die();
			return;
		}

		$removed = self::log_out_device( $user_id, $device );

		if ( $removed ) {
			wp_send_json_success();
		} else {
			wp_send_json_error();
		}

		wp_die();
	}

	/**
	 * Show custom user profile fields.
	 *
	 * @param WP_User $profileuser The current WP_User object.
	 */
	public function custom_user_profile_fields( $profile_user ) {

		?>
		<h2><?php echo wp_kses( __( 'Connected Devices', 'jwt-auth' ) , 'post' ); ?></h2>
		<div id="jwt_auth_devices" style="width:33%">
			<?php echo do_shortcode( '[jwt_auth_devices user_id=' . $profile_user->ID . ']' ); ?>
		</div>
		<?php

	}

	/**
	 * Shortcode to display the user ranking position.
	 *
	 * @param array $atts The shortcode attributes.
	 */
	public function shortcode_jwt_auth_devices( $atts ) {

		if ( ! is_admin() ) {
			return '';
		}

		$atts = shortcode_atts(
			array(
				'user_id' => get_current_user_id(),
			),
			$atts,
			'jwt_auth_devices'
		);

		$user_id = absint( $atts['user_id'] );

		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return '';
		}

		$devices = get_user_meta( $user_id, 'jwt_auth_device', false );

		if ( count( $devices ) === 0 ) {
			return '<p>' . __( 'You have no devices connected', 'jwt-auth' ) . '</p>';
		}

		ob_start();
		?>

		<style>
		.device_area {margin: 0 -5px;}
		.device_area:after {
			content: "";
			display: table;
			clear: both;
		}
		.device_column {
			float: left;
			width: 200px;
			padding: 10px 10px;
			box-sizing: border-box;
		}
		.device_card {
			box-shadow: 0 4px 8px 0 rgba(0, 0, 0, 0.2);
			padding: 16px;
			text-align: center;
			background-color: #f1f1f1;
		}
		.device_title {
			font-size:1vw;
		}
		.device_date {
			font-size:0.7vw;
		}
		.device_agent {
			font-size:0.5vw;
		}
		</style>

		<script type="text/javascript">
		function jwt_auth_remove_device(user_id, device_name, index) {

			if (confirm('Are you sure you want to remove this device access?')) {

				var totalDevices = <?php echo count( $devices ); ?>;

				for (var i=0; i < totalDevices; i++) {
					var btn = document.getElementById("jwt_auth_remove_button-"+i);
					if(btn!=null) { btn.disabled=true; }
				}

				var data = {
					'action': 'remove_device',
					'user_id': user_id,
					'device': device_name,
					'nonce': '<?php echo wp_kses( wp_create_nonce('jwt_auth_remove_device_'.$user_id ) , 'post' ); ?>',
				};

				jQuery.post(ajaxurl, data, function(response) {

					if (response['success'] == true) {

						var elem = document.getElementById("jwt_auth_device-"+index);
						elem.parentNode.removeChild(elem);

						for(var i=0; i < totalDevices; i++){
							var btn = document.getElementById("jwt_auth_remove_button-"+i);
							if(btn!=null) { btn.disabled=false; }
						}						

					} else {

						alert("<?php echo wp_kses( __( "Ops... device couldn't be removed!", 'jwt-auth' ) , 'post' ); ?>");						
					}

				});
			}
		}
		</script>

		<div id="jwt_auth_devices" class="device_area">	

			<?php
			$line = false;

			$total_devices = count( $devices );

			for ( $i = 0; $i < $total_devices; ++$i ) {

				$device      = $devices[ $i ];
				$title       = preg_replace( '/(\S{15})(?=\S)/', '$1 ', $device );
				$title       = ( strlen( $title ) > 30 ) ? substr( $title, 0, 27 ) . '...' : $title;
				$device_data = (array) get_user_meta( $user_id, $this->sanitize_device_key( $device ), true );
				$icon        = ( $device_data['is_mobile'] ) ? 'dashicons-smartphone' : 'dashicons-laptop';
				$date        = $device_data['date'];
				$agent       = $device_data['agent'];
				$agent       = preg_replace( '/(\S{15})(?=\S)/', '$1 ', $agent );

				?>

				<div class="device_column" id="jwt_auth_device-<?php echo esc_attr( $i ); ?>">
					<div class="device_card">
						<span class="dashicons <?php echo esc_attr( $icon ); ?>" style="font-size:28px; color:grey;" ></span>
						<p class="device_title"><h3><?php echo esc_html( $title ); ?></h3></p>
						<p class="device_date"><?php echo esc_html( $date ); ?></p>
						<p class="device_agent"><?php echo esc_html( $agent ); ?></p>

						<?php
						echo '
							<input id="jwt_auth_remove_button-' . esc_attr( $i ) .
							'" class="button wp-generate-pw' .
							'" type="button" value="' . esc_attr( __( 'Remove', 'jwt-auth' )) .
							'" onclick="jwt_auth_remove_device(\'' . esc_attr( $user_id ) . '\',\'' . esc_attr( $device ) . '\',\'' . esc_attr( $i ) . '\' )" />
						';
						?>
					</div>
				</div>
				<?php
			}
			?>

		</div>		
		</br>

		<?php

		return ob_get_clean();
	}
}
