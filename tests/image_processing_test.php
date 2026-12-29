<?php
declare(strict_types=1);

require dirname(__DIR__) . '/db_config.php';

function expectImageProcessing(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$capabilities = stavoImageProcessingCapabilities();
expectImageProcessing(
    array_keys($capabilities) === ['gd', 'jpeg', 'png', 'webp']
    && count(array_filter($capabilities, 'is_bool')) === 4,
    'Die Bildverarbeitungsprüfung muss alle Codec-Fähigkeiten als boolesche Werte melden.'
);
expectImageProcessing(
    !$capabilities['gd'] || ($capabilities['jpeg'] && $capabilities['png']),
    'GD ohne JPEG-/PNG-Codecs darf nicht als vollständige Bildverarbeitung gelten.'
);

$temporaryPath = tempnam(sys_get_temp_dir(), 'stavo-image-processing-');
if (!is_string($temporaryPath)) {
    throw new RuntimeException('Temporäre Testdatei konnte nicht erstellt werden.');
}

try {
    if (!$capabilities['gd']) {
        file_put_contents($temporaryPath, 'image test');
        $missingGdReported = false;
        try {
            stavoReencodeUploadedPhoto($temporaryPath, 'image/jpeg');
        } catch (RuntimeException $exception) {
            $missingGdReported = str_contains($exception->getMessage(), 'PHP-GD fehlt');
        }
        expectImageProcessing($missingGdReported, 'Fehlendes GD muss mit einem konkreten Installationshinweis gemeldet werden.');
    } else {
        foreach (['jpeg', 'png'] as $codec) {
            if (!$capabilities[$codec]) {
                $mime = $codec === 'jpeg' ? 'image/jpeg' : 'image/png';
                $missingCodecReported = false;
                try {
                    stavoReencodeUploadedPhoto($temporaryPath, $mime);
                } catch (RuntimeException $exception) {
                    $missingCodecReported = str_contains($exception->getMessage(), strtoupper($codec));
                }
                expectImageProcessing($missingCodecReported, 'Ein fehlender GD-Codec muss eindeutig gemeldet werden: ' . $codec);
            }
        }

        if ($capabilities['jpeg'] && $capabilities['png']) {
            $source = imagecreatetruecolor(2, 2);
            try {
                expectImageProcessing(imagepng($source, $temporaryPath), 'PNG-Testbild konnte nicht erzeugt werden.');
                $png = stavoReencodeUploadedPhoto($temporaryPath, 'image/png');
                $pngInfo = getimagesizefromstring($png['data']);
                expectImageProcessing(
                    is_array($pngInfo) && $pngInfo['mime'] === 'image/png' && $png['mime'] === 'image/png',
                    'PNG muss serverseitig dekodiert und als valides PNG neu kodiert werden.'
                );

                expectImageProcessing(imagejpeg($source, $temporaryPath, 90), 'JPEG-Testbild konnte nicht erzeugt werden.');
                $jpeg = stavoReencodeUploadedPhoto($temporaryPath, 'image/jpeg');
                $jpegInfo = getimagesizefromstring($jpeg['data']);
                expectImageProcessing(
                    is_array($jpegInfo) && $jpegInfo['mime'] === 'image/jpeg' && $jpeg['mime'] === 'image/jpeg',
                    'JPEG/JPG muss serverseitig dekodiert und als valides JPEG neu kodiert werden.'
                );
            } finally {
                imagedestroy($source);
            }
        }
    }
} finally {
    unlink($temporaryPath);
}

if ($capabilities['gd'] && $capabilities['jpeg'] && $capabilities['png']) {
    echo "Image processing checks passed.\n";
} else {
    echo "Image processing checks passed; this PHP runtime lacks the GD JPEG/PNG codecs for transform tests.\n";
}
