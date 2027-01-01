FROM php:8.4-apache-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libfreetype6-dev \
        libjpeg62-turbo-dev \
        libonig-dev \
        libpng-dev \
        libwebp-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg --with-webp \
    && docker-php-ext-install -j"$(nproc)" gd mbstring pdo_mysql \
    && php -r 'if (!extension_loaded("gd") || !function_exists("imagecreatefromstring") || !function_exists("imagecreatefromjpeg") || !function_exists("imagejpeg") || !function_exists("imagecreatefrompng") || !function_exists("imagepng") || !defined("IMG_JPG") || !defined("IMG_PNG") || (imagetypes() & IMG_JPG) === 0 || (imagetypes() & IMG_PNG) === 0) { fwrite(STDERR, "GD must support JPEG and PNG images\n"); exit(1); }' \
    && rm -rf /var/lib/apt/lists/*

RUN printf 'upload_max_filesize=6M\npost_max_size=7M\n' > /usr/local/etc/php/conf.d/stavo-uploads.ini

COPY docker/apache-stavo.conf /etc/apache2/conf-available/stavo.conf
RUN a2enmod rewrite \
    && a2enconf stavo

WORKDIR /var/www/html
COPY --chown=root:root . /var/www/html/
RUN find /var/www/html -type d -exec chmod 0755 {} + \
    && find /var/www/html -type f -exec chmod 0644 {} +
