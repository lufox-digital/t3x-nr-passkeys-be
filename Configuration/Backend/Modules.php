<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);
use Netresearch\NrPasskeysBe\Controller\AdminModuleController;
use TYPO3\CMS\Backend\Security\SudoMode\Access\AccessLifetime;

return [
    'admin_passkeys' => [
        'parent'         => 'system',
        'position'       => ['after' => 'backend_user_management'],
        'access'         => 'admin',
        'iconIdentifier' => 'passkeys-be-module',
        'labels'         => 'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang_module.xlf',
        'routes'         => [
            '_default' => ['target' => AdminModuleController::class . '::dashboardAction'],
            'mfa'      => ['target' => AdminModuleController::class . '::mfaAction'],
            'mfaFix'   => ['target' => AdminModuleController::class . '::mfaFixAction', 'methods' => ['GET', 'POST']],
            // The sudo mode group of the core's be_users and be_groups MFA fields
            // (TCA authenticationContext), so one verification also covers the
            // DataHandler check of mfa_providers.
            'mfaFixApply' => [
                'target'   => AdminModuleController::class . '::mfaFixApplyAction',
                'methods'  => ['POST'],
                'sudoMode' => ['group' => 'be.userManagement', 'lifetime' => AccessLifetime::veryShort],
            ],
            'mfaFixResult' => ['target' => AdminModuleController::class . '::mfaFixResultAction'],
            'help'         => ['target' => AdminModuleController::class . '::helpAction'],
        ],
    ],
];
