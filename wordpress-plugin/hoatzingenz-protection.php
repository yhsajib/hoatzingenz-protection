<?php
/**
 * Plugin Name: HoatzinGenz Protection & Root Cause Agent
 * Description: Production website incident root-cause diagnostics and upload security protection for WordPress.
 * Version: 2.0.0
 * Author: HoatzinGenz Security Team
 * License: MIT
 */

if (!defined('ABSPATH')) {
    exit;
}

function hoatzingenz_locate_sdk_base(): ?string {
    $candidates = [
        __DIR__ . '/diagnostic-sdk',
        __DIR__ . '/../diagnostic-sdk',
        '/opt/hoatzingenz-protection/diagnostic-sdk',
    ];
    foreach ($candidates as $dir) {
        if (is_file($dir . '/src/Core/DiagnosticSDK.php')) {
            return $dir;
        }
    }
    return null;
}

function hoatzingenz_init_protection(): void {
    $sdkBase = hoatzingenz_locate_sdk_base();
    if ($sdkBase === null) {
        return; // Fail-open: never crash WordPress if SDK is not installed
    }

    require_once $sdkBase . '/src/Security/SecretRedactor.php';
    require_once $sdkBase . '/src/Security/FIMScanner.php';
    require_once $sdkBase . '/src/Storage/LocalSpool.php';
    require_once $sdkBase . '/src/Core/RingBuffer.php';
    require_once $sdkBase . '/src/Core/Tracker.php';
    require_once $sdkBase . '/src/Errors/ErrorHandler.php';
    require_once $sdkBase . '/src/Core/DiagnosticSDK.php';
    require_once $sdkBase . '/adapters/WordPress/WordPressAdapter.php';

    $projectKey = defined('HOATZINGENZ_PROJECT_KEY')
        ? HOATZINGENZ_PROJECT_KEY
        : (string) get_option('hoatzingenz_project_key', '');

    // Store spool & quarantine outside public wp-content/uploads so telemetry is never web-accessible
    $siteHash = substr(hash('sha256', (string) ABSPATH), 0, 12);
    $privateBase = rtrim(sys_get_temp_dir(), '/') . '/hoatzingenz_' . $siteHash;

    $sdk = \Hoatzingenz\Diagnostic\Core\DiagnosticSDK::init([
        'project_key' => $projectKey,
        'environment' => defined('WP_ENVIRONMENT_TYPE') ? WP_ENVIRONMENT_TYPE : 'production',
        'spool_path' => $privateBase . '/spool',
        'security' => [
            'fim_enabled' => true,
            'quarantine_dir' => $privateBase . '/quarantine',
        ],
    ]);

    if ($sdk !== null) {
        new \Hoatzingenz\Diagnostic\Adapters\WordPress\WordPressAdapter($sdk);
    }
}

add_action('plugins_loaded', 'hoatzingenz_init_protection');
