<?php
declare(strict_types=1);

/**
 * Send an isolated shipment-check request to the private no-network worker.
 * The worker implements the intentionally vulnerable Low / partially filtered
 * Medium path and the safe Hard path.
 */
function shipmentProof(string $tracking, string $mode): ?array {
    if (!in_array($mode, ['low', 'medium', 'hard'], true)) {
        return null;
    }
    $socket = @stream_socket_client(
        'unix:///run/vulnmart-lab/proof.sock',
        $errorCode,
        $errorMessage,
        1.0,
        STREAM_CLIENT_CONNECT
    );
    if (!is_resource($socket)) {
        return null;
    }

    try {
        stream_set_timeout($socket, 10);
        $request = json_encode(
            ['tracking' => $tracking, 'mode' => $mode],
            JSON_THROW_ON_ERROR
        ) . "\n";
        $offset = 0;
        while ($offset < strlen($request)) {
            $written = @fwrite($socket, substr($request, $offset));
            if ($written === false || $written === 0) {
                return null;
            }
            $offset += $written;
        }
        $response = @fgets($socket, 16385);
        $metadata = stream_get_meta_data($socket);
        if (!is_string($response) || strlen($response) > 16384 ||
            !str_ends_with($response, "\n") || $metadata['timed_out']) {
            return null;
        }
        try {
            $decoded = json_decode($response, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        return is_array($decoded) ? $decoded : null;
    } finally {
        fclose($socket);
    }
}
