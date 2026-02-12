
# Generate a 32-byte random key
head -c 32 /dev/urandom > aes_key.bin

# Generate a 16-byte random IV
head -c 16 /dev/urandom > aes_iv.bin

# Restrict file permissions (read-only for owner)
chmod 400 aes_*.bin

# Change ownership to root user and group
chown root:root aes_*.bin
