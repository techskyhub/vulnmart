<?php
declare(strict_types=1);

require_once __DIR__ . '/shipment_proof.php';

// NOTE: the tracking codes below must stay in sync with deploy/shipments.txt,
// which the isolated worker greps. The two live in separate containers by design
// (the worker has no app mounts), so they cannot share one file.
function shipmentFixtures(): array {
    return [
        'VM-DEMO-1001' => [
            'tracking' => 'VM-DEMO-1001',
            'carrier' => 'Northline Shipping',
            'status' => 'In transit',
            'destination' => 'Central distribution area',
            'estimated_delivery' => 'Within 2 business days',
            'events' => [
                ['label' => 'In transit', 'detail' => 'Departed the regional sorting facility.'],
                ['label' => 'Accepted by carrier', 'detail' => 'Northline Shipping received the parcel.'],
                ['label' => 'Shipment created', 'detail' => 'VulnMart prepared the parcel.'],
            ],
        ],
        'VM-DEMO-1002' => [
            'tracking' => 'VM-DEMO-1002',
            'carrier' => 'Northline Shipping',
            'status' => 'Delivered',
            'destination' => 'Western distribution area',
            'estimated_delivery' => 'Delivered',
            'events' => [
                ['label' => 'Delivered', 'detail' => 'Delivery completed in the destination area.'],
                ['label' => 'Out for delivery', 'detail' => 'Parcel left the local delivery facility.'],
                ['label' => 'Accepted by carrier', 'detail' => 'Northline Shipping received the parcel.'],
            ],
        ],
        'VM-DEMO-1003' => [
            'tracking' => 'VM-DEMO-1003',
            'carrier' => 'Northline Shipping',
            'status' => 'Preparing shipment',
            'destination' => 'Eastern distribution area',
            'estimated_delivery' => 'Awaiting carrier pickup',
            'events' => [
                ['label' => 'Shipment created', 'detail' => 'VulnMart is preparing the parcel for collection.'],
            ],
        ],
    ];
}

/**
 * Low deliberately passes the public tracking value to a shell-built local
 * shipment-cache lookup. The only affected service is the isolated proof
 * worker container. Medium demonstrates incomplete delimiter filtering.
 * Hard validates the full tracking-code grammar before a direct fixture lookup.
 */
function shipmentTracking(mixed $value, string $mode, ?callable $proofRunner = null): array {
    if (!in_array($mode, ['low', 'medium', 'hard'], true)) {
        $mode = 'hard';
    }

    $result = static fn(
        int $status,
        string $outcome,
        string $message,
        ?array $shipment = null,
        ?array $execution = null
    ): array => [
        'http_status' => $status,
        'outcome' => $outcome,
        'message' => $message,
        'shipment' => $shipment,
        'execution' => $execution,
        'difficulty' => $mode,
        'shipment_fixture' => true,
    ];

    if (!is_string($value) || $value === '' || strlen($value) > 96 ||
        preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
        return $result(400, 'invalid', 'Enter a valid shipment tracking number.');
    }

    $tracking = trim($value);
    if ($tracking === '') {
        return $result(400, 'invalid', 'Enter a valid shipment tracking number.');
    }

    $fixtures = shipmentFixtures();

    if ($mode === 'hard') {
        if (preg_match('/\AVM-DEMO-[0-9]{4}\z/', $tracking) !== 1) {
            return $result(400, 'blocked', 'Use a tracking number in the format VM-DEMO-1234.');
        }
        if (!isset($fixtures[$tracking])) {
            return $result(200, 'not_found', 'We could not find a shipment with that tracking number.');
        }
        return $result(200, 'found', 'Shipment found.', $fixtures[$tracking]);
    }

    if ($mode === 'medium' && preg_match('/[;&|]/', $tracking) === 1) {
        return $result(400, 'blocked', 'This training level rejects common command separators.');
    }

    try {
        $runner = $proofRunner ?? 'shipmentProof';
        $proof = $runner($tracking, $mode);
    } catch (Throwable) {
        $proof = null;
    }

    if (!is_array($proof) || ($proof['executed'] ?? false) !== true ||
        !is_int($proof['exit_code'] ?? null) ||
        !is_string($proof['stdout'] ?? null) ||
        strlen($proof['stdout']) > 8192) {
        return $result(503, 'lab_unavailable', 'The isolated training worker did not return a valid result.');
    }

    $shipment = $fixtures[$tracking] ?? null;
    $outcome = $shipment !== null ? 'found' : 'not_found';

    return $result(
        200,
        $outcome,
        $shipment !== null ? 'Shipment found.' : 'No matching sample shipment was found.',
        $shipment,
        [
            'kind' => 'isolated_shipment_check',
            'stdout' => $proof['stdout'],
            'exit_code' => $proof['exit_code'],
        ]
    );
}
