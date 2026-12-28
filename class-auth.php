<?php
/**
 * Setup JWT-Auth.
 *
 * @package jwt-auth
 */

namespace JWTAuth;

use Exception;

use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

/**
 * The public-facing functionality of the plugin.
 */
class Auth {
	/**
	 * The namespace to add to the api calls.
	 *
	 * @var string The namespace to add to the api call
	 */
	private $namespace;

	/**
	 * Store errors to display if the JWT is wrong
	 *
	 * @var WP_REST_Response
	 */
	private $jwt_error = null;

	/**
	 * The REST API slug.
	 *
	 * @var string
	 */
	private $rest_api_slug = 'wp-json';

	/**
	 * Setup action & filter hooks.
	 */
	public function __construct() {
		$this->namespace = 'jwt-auth/v1';
	}

	/**
	 * Add the endpoints to the API
	 */
	public function register_rest_routes() {
		register_rest_route(
			$this->namespace,
			'token',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'get_token' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			$this->namespace,
			'token/validate',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'validate_token' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			$this->namespace,
			'token/refresh',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'refresh_token' ),
				'permission_callback' => '__return_true',
			)
		);

		register_rest_route(
			$this->namespace,
			'token/revoke',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'revoke_token' ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Add CORs suppot to the request.
	 */
	public function add_cors_support() {
		global $wp_version;

		$enable_cors = defined( 'JWT_AUTH_CORS_ENABLE' ) ? JWT_AUTH_CORS_ENABLE : false;

		if ( ! $enable_cors ) {
			return;
		}

		// Hook exists since 5.5.0
		if ( version_compare( $wp_version, '5.5.0', '>=' ) ) {
			add_filter( 'rest_allowed_cors_headers', function ( array $headers ) {

				$filters = apply_filters( 'jwt_auth_cors_allow_headers', 'X-Requested-With, Content-Type, Accept, Origin, Authorization, Cookie' );

				$split = preg_split( "/[\s,]+/", $filters );

				return array_unique( array_merge( $headers, $split ) );
			} );
		} else if ( ! headers_sent() ) {
			$headers = apply_filters( 'jwt_auth_cors_allow_headers', 'X-Requested-With, Content-Type, Accept, Origin, Authorization, Cookie' );

			header( sprintf( 'Access-Control-Allow-Headers: %s', $headers ) );
		}
	}

	/**
	 * Authenticate user either via wp_authenticate or custom auth (e.g: OTP).
	 *
	 * @param string $username The username.
	 * @param string $password The password.
	 * @param mixed  $custom_auth The custom auth data (if any).
	 *
	 * @return WP_User|WP_Error $user Returns WP_User object if success, or WP_Error if failed.
	 */
	public function authenticate_user( $username, $password, $custom_auth = '' ) {
		// If using custom authentication.
		if ( $custom_auth ) {
			$custom_auth_error = new WP_Error( 'jwt_auth_custom_auth_failed', __( 'Custom authentication failed.', 'jwt-auth' ) );

			/**
			 * Do your own custom authentication and return the result through this filter.
			 * It should return either WP_User or WP_Error.
			 */
			$user = apply_filters( 'jwt_auth_do_custom_auth', $custom_auth_error, $username, $password, $custom_auth );
		} else {
			$user = wp_authenticate( $username, $password );
		}

		return $user;
	}

	/**
	 * Get token by sending POST request to jwt-auth/v1/token.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return WP_REST_Response The response.
	 */
	public function get_token( WP_REST_Request $request ) {
		$secret_key = defined( 'JWT_AUTH_SECRET_KEY' ) ? JWT_AUTH_SECRET_KEY : false;

		$username      = $request->get_param( 'username' );
		$password      = $request->get_param( 'password' );
		$custom_auth   = $request->get_param( 'custom_auth' );
		$refresh_token = $this->get_request_refresh_token( $request );

		// First thing, check the secret key if not exist return a error.
		if ( ! $secret_key ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 500,
					'code'       => 'jwt_auth_bad_config',
					'message'    => __( 'JWT is not configured properly.', 'jwt-auth' ),
					'data'       => array(),
				),
				500
			);
		}

		if ( ( isset( $username ) && ! isset( $password ) )
			|| ( ! isset( $username ) && isset( $password ) )
			|| ( ! isset( $username ) && ! isset( $password ) && '' === $refresh_token ) ) {
			$user = new WP_Error(
				'jwt_auth_missing_credentials',
				__( 'Username and password are required', 'jwt-auth' ),
				array(
					'status' => 400,
				)
			);
		}

		if ( isset( $username ) && isset( $password ) ) {
			$user = $this->authenticate_user( $username, $password, $custom_auth );
		}
		elseif ( '' !== $refresh_token ) {
			// The refresh token from the request body, or else from the cookie.
			$device  = $this->get_request_device( $request );
			$user_id = $this->validate_refresh_token( $refresh_token, $device );

			// If we receive a REST response, then validation failed.
			if ( $user_id instanceof WP_REST_Response ) {
				return $user_id;
			}
			$user = get_user_by( 'id', $user_id );

			if ( ! $user ) {
				$user = new WP_Error(
					'jwt_auth_invalid_refresh_token',
					__( 'Invalid refresh token', 'jwt-auth' ),
					array(
						'status' => 401,
					)
				);
			}
		}

		// If the authentication is failed return error response.
		if ( is_wp_error( $user ) ) {
			$error_code = $user->get_error_code();

			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => $error_code,
					'message'    => wp_strip_all_tags( $user->get_error_message( $error_code ) ),
					'data'       => array(),
				),
				401
			);
		}

		// Valid credentials, the user exists, let's generate the token.
		$response = $this->generate_token( $user, false );

		// Issue a refresh token: as a HttpOnly cookie by default, or in the
		// response body if the client asked for it with token_transport=body.
		if ( $username && $password ) {
			$refresh_token_data = $this->generate_refresh_token( $user, $this->get_request_device( $request ) );

			if ( $this->is_body_transport( $request ) ) {
				$this->invalidate_cookie();
				if ( is_array( $response ) ) {
					$response['data']['refresh_token'] = $refresh_token_data['token'];
				}
			} else {
				$this->set_refresh_token_cookie( $refresh_token_data );
			}
		}

		return $response;
	}

	/**
	 * Generate access token.
	 *
	 * @param WP_User $user The WP_User object.
	 * @param bool    $return_raw Whether or not to return as raw token string.
	 *
	 * @return WP_REST_Response|string Return as raw token string or as a formatted WP_REST_Response.
	 */
	public function generate_token( $user, $return_raw = true ) {
		$secret_key = defined( 'JWT_AUTH_SECRET_KEY' ) ? JWT_AUTH_SECRET_KEY : false;
		$issued_at  = time();
		$not_before = $issued_at;
		$not_before = apply_filters( 'jwt_auth_not_before', $not_before, $issued_at );
		$expire     = $issued_at + ( MINUTE_IN_SECONDS * 10 );
		$expire     = apply_filters( 'jwt_auth_expire', $expire, $issued_at );

		$payload = array(
			'iss'  => $this->get_iss(),
			'iat'  => $issued_at,
			'nbf'  => $not_before,
			'exp'  => $expire,
			'data' => array(
				'user' => array(
					'id' => $user->ID,
				),
			),
		);

		$alg = $this->get_alg();

		// Let the user modify the token data before the sign.
		$token = JWT::encode( apply_filters( 'jwt_auth_payload', $payload, $user ), $secret_key, $alg );

		// If return as raw token string.
		if ( $return_raw ) {
			return $token;
		}

		// The token is signed, now create object with basic info of the user.
		$response = array(
			'success'    => true,
			'statusCode' => 200,
			'code'       => 'jwt_auth_valid_credential',
			'message'    => __( 'Credential is valid', 'jwt-auth' ),
			'data'       => array(
				'token'       => $token,
				'id'          => $user->ID,
				'email'       => $user->user_email,
				'nicename'    => $user->user_nicename,
				'firstName'   => $user->first_name,
				'lastName'    => $user->last_name,
				'displayName' => $user->display_name,
			),
		);

		// Let the user modify the data before send it back.
		return apply_filters( 'jwt_auth_valid_credential_response', $response, $user );
	}

	/**
	 * Sends a new refresh token as a HttpOnly cookie.
	 *
	 * Generates and stores a new refresh token for the device the request was
	 * sent with, replacing the device's previous one, and sets the cookie.
	 *
	 * @param \WP_User         $user The WP_User object.
	 * @param \WP_REST_Request $request The request.
	 *
	 * @return void
	 */
	public function send_refresh_token( \WP_User $user, \WP_REST_Request $request ) {
		$this->set_refresh_token_cookie( $this->generate_refresh_token( $user, $this->get_request_device( $request ) ) );
	}

	/**
	 * Generates and stores a new refresh token for a user's device.
	 *
	 * The refresh token replaces the previous one of the given device only, not
	 * affecting other devices.
	 *
	 * @param \WP_User $user The WP_User object.
	 * @param string   $device The device value the request was sent with.
	 *
	 * @return array The refresh token as sent to the client ('token'), its expiry timestamp ('expires') and the device ('device').
	 */
	public function generate_refresh_token( \WP_User $user, $device ) {
		$device        = (string) $device;
		$refresh_token = bin2hex( random_bytes( 32 ) );
		$created       = time();
		$expires       = $created + DAY_IN_SECONDS * 30;
		$expires       = apply_filters( 'jwt_auth_refresh_expire', $expires, $created );

		$user_refresh_tokens = get_user_meta( $user->ID, 'jwt_auth_refresh_tokens', true );
		if ( ! is_array( $user_refresh_tokens ) ) {
			$user_refresh_tokens = array();
		}
		$user_refresh_tokens[ $device ] = array(
			'token'   => $refresh_token,
			'expires' => $expires,
		);
		update_user_meta( $user->ID, 'jwt_auth_refresh_tokens', $user_refresh_tokens );

		// Store next expiry for cron_purge_expired_refresh_tokens event.
		$expires_next = $expires;
		foreach ( $user_refresh_tokens as $device_data ) {
			if ( $device_data['expires'] < $expires_next ) {
				$expires_next = $device_data['expires'];
			}
		}
		update_user_meta( $user->ID, 'jwt_auth_refresh_tokens_expires_next', $expires_next );

		return array(
			'token'   => $user->ID . '.' . $refresh_token,
			'expires' => $expires,
			'device'  => $device,
		);
	}

	/**
	 * Sets the refresh token cookie.
	 *
	 * @param array $refresh_token_data The refresh token data from generate_refresh_token().
	 *
	 * @return void
	 */
	private function set_refresh_token_cookie( array $refresh_token_data ) {
		setcookie( 'refresh_token', $refresh_token_data['token'], $refresh_token_data['expires'], COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true );
	}

	/**
	 * Expires the refresh token cookie.
	 *
	 * @return void
	 */
	public function invalidate_cookie() {
		setcookie( 'refresh_token', '', time() - HOUR_IN_SECONDS, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true );
	}

	/**
	 * Get the token issuer.
	 *
	 * @return string The token issuer (iss).
	 */
	public function get_iss() {
		return apply_filters( 'jwt_auth_iss', get_bloginfo( 'url' ) );
	}

	/**
	 * Get the supported jwt auth signing algorithm.
	 *
	 * @see https://tools.ietf.org/html/draft-ietf-jose-json-web-algorithms-40
	 *
	 * @return string $alg
	 */
	public function get_alg() {
		return apply_filters( 'jwt_auth_alg', 'HS256' );
	}

	/**
	 * Determine if given response is an error response.
	 *
	 * @param mixed $response The response.
	 * @return boolean
	 */
	public function is_error_response( $response ) {
		if ( ! empty( $response ) && property_exists( $response, 'data' ) && is_array( $response->data ) ) {
			if ( ! isset( $response->data['success'] ) || ! $response->data['success'] ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Public token validation function based on Authorization header.
	 *
	 * @param bool $return_response Either to return full WP_REST_Response or to return the payload only.
	 *
	 * @return WP_REST_Response | Array Returns WP_REST_Response or token's $payload.
	 */
	public function validate_token( $return_response = true ) {
		global $l10n;

		$has_l10n = isset( $l10n[ 'jwt-auth' ] );

		/**
		 * Looking for the HTTP_AUTHORIZATION header, if not present just
		 * return the user.
		 */
		$headerkey = apply_filters( 'jwt_auth_authorization_header', 'HTTP_AUTHORIZATION' );
		$auth      = isset( $_SERVER[ $headerkey ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $headerkey ] ) ) : false;

		// Double check for different auth header string (server dependent).
		if ( ! $auth ) {
			$auth = isset( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) ) : false;
		}

		if ( ! $auth ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_no_auth_header',
					'message'    => $has_l10n ? __( 'Authorization header not found.', 'jwt-auth' ) : 'Authorization header not found.',
					'data'       => array(),
				),
				401
			);
		}

		/**
		 * The HTTP_AUTHORIZATION is present, verify the format.
		 * If the format is wrong return the user.
		 */
		list($token) = sscanf( $auth, 'Bearer %s' );

		if ( ! $token ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_bad_auth_header',
					'message'    => $has_l10n ? __( 'Authorization header malformed.', 'jwt-auth' ) : 'Authorization header malformed.',
					'data'       => array(),
				),
				401
			);
		}

		// Get the Secret Key.
		$secret_key = defined( 'JWT_AUTH_SECRET_KEY' ) ? JWT_AUTH_SECRET_KEY : false;

		if ( ! $secret_key ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_bad_config',
					'message'    => $has_l10n ? __( 'JWT is not configured properly.', 'jwt-auth' ) : 'JWT is not configured properly.',
					'data'       => array(),
				),
				401
			);
		}

		// Try to decode the token.
		try {
			$alg     = $this->get_alg();
			$payload = JWT::decode( $token, new Key( $secret_key , $alg ));

			// The Token is decoded now validate the iss.
			if ( $payload->iss !== $this->get_iss() ) {
				// The iss do not match, return error.
				return new WP_REST_Response(
					array(
						'success'    => false,
						'statusCode' => 401,
						'code'       => 'jwt_auth_bad_iss',
						'message'    => $has_l10n ? __( 'The iss do not match with this server.', 'jwt-auth' ) : 'The iss do not match with this server.',
						'data'       => array(),
					),
					401
				);
			}

			// Check the user id existence in the token.
			if ( ! isset( $payload->data->user->id ) ) {
				// No user id in the token, abort!!
				return new WP_REST_Response(
					array(
						'success'    => false,
						'statusCode' => 401,
						'code'       => 'jwt_auth_bad_request',
						'message'    => $has_l10n ? __( 'User ID not found in the token.', 'jwt-auth' ) : 'User ID not found in the token.',
						'data'       => array(),
					),
					401
				);
			}

			// So far so good, check if the given user id exists in db.
			$user = get_user_by( 'id', $payload->data->user->id );

			if ( ! $user ) {
				// No user id in the token, abort!!
				return new WP_REST_Response(
					array(
						'success'    => false,
						'statusCode' => 401,
						'code'       => 'jwt_auth_invalid_token',
						'message'    => $has_l10n ? __( "Invalid token", 'jwt-auth' ) : "Invalid token",
						'data'       => array(),
					),
					401
				);
			}

			// Check extra condition if exists.
			$failed_msg = apply_filters( 'jwt_auth_extra_token_check', '', $user, $token, $payload );

			if ( ! empty( $failed_msg ) ) {
				// No user id in the token, abort!!
				return new WP_REST_Response(
					array(
						'success'    => false,
						'statusCode' => 401,
						'code'       => 'jwt_auth_obsolete_token',
						'message'    => $has_l10n ? __( 'Token is obsolete', 'jwt-auth' ) : 'Token is obsolete',
						'data'       => array(),
					),
					401
				);
			}

			// Everything looks good, return the payload if $return_response is set to false.
			if ( ! $return_response ) {
				return $payload;
			}

			$response = array(
				'success'    => true,
				'statusCode' => 200,
				'code'       => 'jwt_auth_valid_token',
				'message'    => $has_l10n ? __( 'Token is valid', 'jwt-auth' ) : 'Token is valid',
				'data'       => array(),
			);

			$response = apply_filters( 'jwt_auth_valid_token_response', $response, $user, $token, $payload );

			// Otherwise, return success response.
			return new WP_REST_Response( $response );
		} catch ( Exception $e ) {
			// Something is wrong when trying to decode the token, return error response.
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_invalid_token',
					'message'    => $e->getMessage(),
					'data'       => array(),
				),
				401
			);
		}
	}

	/**
	 * Validates refresh token and generates a new refresh token.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return WP_REST_Response Returns WP_REST_Response.
	 */
	public function refresh_token( WP_REST_Request $request ) {
		// The refresh token from the request body, or else from the cookie.
		$refresh_token = $this->get_request_refresh_token( $request );
		if ( '' === $refresh_token ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_no_auth_cookie',
					'message'    => __( 'Refresh token not provided.', 'jwt-auth' ),
				),
				401
			);
		}
		$device = $this->get_request_device( $request );

		$user_id = $this->validate_refresh_token( $refresh_token, $device );
		if ( $user_id instanceof WP_REST_Response ) {
			return $user_id;
		}

		// Generate a new refresh token, replacing the one just used.
		$user               = get_user_by( 'id', $user_id );
		$refresh_token_data = $this->generate_refresh_token( $user, $device );

		$response = array(
			'success'    => true,
			'statusCode' => 200,
			'code'       => 'jwt_auth_valid_token',
			'message'    => __( 'Token is valid', 'jwt-auth' ),
		);

		// The new refresh token goes back in the response body only if the
		// client asked for that and sent the old one in the body. One that
		// came from the HttpOnly cookie always goes back in the cookie, so
		// scripts on the page can never read it.
		if ( $this->is_body_transport( $request ) && '' !== $this->get_request_body_refresh_token( $request ) ) {
			$this->invalidate_cookie();
			$response['refresh_token'] = $refresh_token_data['token'];
		} else {
			$this->set_refresh_token_cookie( $refresh_token_data );
		}

		return new WP_REST_Response( $response );
	}

	/**
	 * Revokes a refresh token, logging out the device it was issued for.
	 *
	 * The refresh token is read from the request body, or else from the cookie.
	 * If it is genuine (even if it has expired), the device is logged out in
	 * the same way as when it is removed from the user's connected devices:
	 * its refresh tokens are deleted, and its access tokens are refused from
	 * then on. Anything else is ignored. The response is the same either way,
	 * so it does not reveal whether a token was valid, and the refresh token
	 * cookie is always expired.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return WP_REST_Response Returns WP_REST_Response.
	 */
	public function revoke_token( WP_REST_Request $request ) {
		$refresh_token = $this->get_request_refresh_token( $request );
		$device        = $this->get_request_device( $request );

		if ( '' !== $refresh_token ) {
			$user_id = $this->get_refresh_token_owner( $refresh_token, $device );

			if ( $user_id ) {
				Devices::log_out_device( $user_id, $device );
			}
		}

		$this->invalidate_cookie();

		return new WP_REST_Response(
			array(
				'success'    => true,
				'statusCode' => 200,
				'code'       => 'jwt_auth_revoked_token',
				'message'    => __( 'Refresh token revoked.', 'jwt-auth' ),
			),
			200
		);
	}

	/**
	 * Get the user a refresh token was issued to, if it is the one stored for
	 * the device, whether or not it has expired.
	 *
	 * @param string $refresh_token The refresh token.
	 * @param string $device The device of the refresh token.
	 * @return int The user ID, or 0 if the refresh token is not the one stored.
	 */
	private function get_refresh_token_owner( $refresh_token, $device ) {
		$parts = explode( '.', $refresh_token );
		if ( count( $parts ) !== 2 || empty( intval( $parts[0] ) ) || empty( $parts[1] ) ) {
			return 0;
		}

		$user_id             = intval( $parts[0] );
		$user_refresh_tokens = get_user_meta( $user_id, 'jwt_auth_refresh_tokens', true );

		if ( ! is_array( $user_refresh_tokens ) || empty( $user_refresh_tokens[ $device ]['token'] ) ) {
			return 0;
		}

		return hash_equals( (string) $user_refresh_tokens[ $device ]['token'], $parts[1] ) ? $user_id : 0;
	}

	/**
	 * Validates refresh token.
	 *
	 * @param string $refresh_token_value The refresh token to validate.
	 * @param string $device The device of the refresh token.
	 * @return int|WP_REST_Response Returns user ID if valid or WP_REST_Response on error.
	 */
	public function validate_refresh_token( $refresh_token_value, $device ) {
		$parts = explode( '.', $refresh_token_value );
		if ( count( $parts ) !== 2 || empty( intval( $parts[0] ) ) || empty( $parts[1] ) ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_invalid_refresh_token',
					'message'    => __( 'Invalid refresh token', 'jwt-auth' ),
				),
				401
			);
		}

		// The refresh token must match the last issued refresh token for the passed
		// device.
		$user_id             = intval( $parts[0] );
		$user_refresh_tokens = get_user_meta( $user_id, 'jwt_auth_refresh_tokens', true );
		$refresh_token       = $parts[1];

		if ( empty( $user_refresh_tokens[ $device ]['token'] ) ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_invalid_refresh_token',
					'message'    => __( 'Invalid refresh token', 'jwt-auth' ),
				),
				401
			);
		} elseif ( ! hash_equals( (string) $user_refresh_tokens[ $device ]['token'], $refresh_token ) ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_obsolete_refresh_token',
					'message'    => __( 'Refresh token is obsolete', 'jwt-auth' ),
				),
				401
			);
		} elseif ( time() > $user_refresh_tokens[ $device ]['expires'] ) {
			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_expired_refresh_token',
					'message'    => __( 'Refresh token has expired', 'jwt-auth' ),
				),
				401
			);
		} elseif ( ! Devices::is_refresh_token_device_allowed( $user_id, $device ) ) {
			// The device was removed from the user's connected devices.
			Devices::revoke_unlisted_refresh_tokens( $user_id );

			return new WP_REST_Response(
				array(
					'success'    => false,
					'statusCode' => 401,
					'code'       => 'jwt_auth_invalid_refresh_token',
					'message'    => __( 'Invalid refresh token', 'jwt-auth' ),
				),
				401
			);
		}

		return $user_id;
	}

	/**
	 * Get the device value a request was sent with.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return string The device value, or an empty string if none.
	 */
	private function get_request_device( WP_REST_Request $request ) {
		$device = $request->get_param( 'device' );
		return is_scalar( $device ) && $device ? (string) $device : '';
	}

	/**
	 * Get the refresh token a request was sent with.
	 *
	 * The refresh_token parameter in the request body (JSON or form data) is
	 * used if given, otherwise the refresh_token cookie. A refresh token in
	 * the URL is ignored, so it does not end up in server logs.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return string The refresh token, or an empty string if none.
	 */
	private function get_request_refresh_token( WP_REST_Request $request ) {
		$refresh_token = $this->get_request_body_refresh_token( $request );

		if ( '' === $refresh_token ) {
			$refresh_token = isset( $_COOKIE['refresh_token'] ) && is_string( $_COOKIE['refresh_token'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['refresh_token'] ) ) : '';
		}

		return $refresh_token;
	}

	/**
	 * Get the refresh token sent in the request body (JSON or form data).
	 *
	 * @param WP_REST_Request $request The request.
	 * @return string The refresh token, or an empty string if none.
	 */
	private function get_request_body_refresh_token( WP_REST_Request $request ) {
		$json_params   = $request->get_json_params();
		$body_params   = $request->get_body_params();
		$refresh_token = isset( $json_params['refresh_token'] ) ? $json_params['refresh_token'] : ( isset( $body_params['refresh_token'] ) ? $body_params['refresh_token'] : null );

		return is_string( $refresh_token ) ? sanitize_text_field( $refresh_token ) : '';
	}

	/**
	 * Whether the client asked for refresh tokens in the response body
	 * instead of a cookie.
	 *
	 * @param WP_REST_Request $request The request.
	 * @return bool
	 */
	private function is_body_transport( WP_REST_Request $request ) {
		return 'body' === $request->get_param( 'token_transport' );
	}

	/**
	 * This is our Middleware to try to authenticate the user according to the token sent.
	 *
	 * @param int|bool $user_id User ID if one has been determined, false otherwise.
	 * @return int|bool User ID if one has been determined, false otherwise.
	 */
	public function determine_current_user( $user_id ) {
		/**
		 * This hook only should run on the REST API requests to determine
		 * if the user in the Token (if any) is valid, for any other
		 * normal call ex. wp-admin/.* return the user.
		 *
		 * @since 1.2.3
		 */
		$this->rest_api_slug = get_option( 'permalink_structure' ) ? rest_get_url_prefix() : '?rest_route=/';

		$request_uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$valid_api_uri = strpos( $request_uri, $this->rest_api_slug );

		// Skip validation if not a REST API request or a user was determined already.
		if ( ! $valid_api_uri || $user_id ) {
			return $user_id;
		}

		/**
		 * If the request URI is for validate the token don't do anything,
		 * This avoid double calls to the validate_token function.
		 */
		$validate_uri = strpos( $request_uri, 'token/validate' );

		if ( $validate_uri > 0 ) {
			return $user_id;
		}

		$payload = $this->validate_token( false );

		// If $payload is an error response, then the client did not send a token,
		// or the token is invalid, the client uses a different way to authenticate,
		// or the endpoint does not require authentication.
		// Let the endpoint do its regular access checks.
		if ( $this->is_error_response( $payload ) ) {
			return $user_id;
		}

		// Everything is ok here, return the user ID stored in the token.
		return $payload->data->user->id;
	}

	/**
	 * Filter to hook the rest_pre_dispatch, if there is an error in the request
	 * send it, if there is no error just continue with the current request.
	 *
	 * @param mixed           $result Can be anything a normal endpoint can return, or null to not hijack the request.
	 * @param WP_REST_Server  $server Server instance.
	 * @param WP_REST_Request $request The request.
	 *
	 * @return mixed $result
	 */
	public function rest_pre_dispatch( $result, WP_REST_Server $server, WP_REST_Request $request ) {
		if ( $this->is_error_response( $this->jwt_error ) ) {
			return $this->jwt_error;
		}

		if ( empty( $result ) ) {
			return $result;
		}

		return $result;
	}
}
