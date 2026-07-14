"""AES-128 block cipher"""

from .constants import S_BOX, INV_S_BOX, RCON


# ---------------------------------------------------------------- validation

def validate_bytes(byte_values: list, expected_length: int, name: str) -> None:
    """Check a list of bytes: right type, right length, each value 0-255."""
    if not isinstance(byte_values, list):
        raise TypeError(f'{name} must be a list')

    if len(byte_values) != expected_length:
        raise ValueError(f'{name} must be exactly {expected_length} bytes')

    for byte_value in byte_values:
        if not isinstance(byte_value, int):
            raise TypeError(f'{name} byte must be an integer')

        if not 0 <= byte_value <= 255:
            raise ValueError(f'{name} byte must be between 0 and 255')


def validate_state_matrix(state_matrix: list, name: str = 'state matrix') -> None:
    """Check a 4x4 matrix of bytes."""
    if not isinstance(state_matrix, list):
        raise TypeError(f'{name} must be a list')

    if len(state_matrix) != 4:
        raise ValueError(f'{name} must contain exactly 4 rows')

    for row_bytes in state_matrix:
        validate_bytes(row_bytes, 4, f'{name} row')


# ------------------------------------------------------------ GF(2^8) math

def multiply_by_two(byte_value: int) -> int:
    """Multiply a byte by 2 in GF(2^8). (Called "xtime" in the AES spec.)"""
    validate_bytes([byte_value], 1, 'input')

    high_bit = byte_value & 0x80

    byte_value = byte_value << 1

    byte_value = byte_value & 0xFF

    # Overflow: reduce by the AES modulus polynomial (0x1B).
    if high_bit:
        byte_value = byte_value ^ 0x1B

    return byte_value


def multiply_in_gf256(multiplicand_byte: int, multiplier_byte: int) -> int:
    """Multiply two bytes in GF(2^8) by shift-and-add."""
    validate_bytes([multiplicand_byte, multiplier_byte], 2, 'input')

    product_byte = 0

    # Each set bit of the multiplier adds (XOR) the multiplicand, which doubles each step.
    while multiplier_byte > 0:
        if multiplier_byte & 1:
            product_byte = product_byte ^ multiplicand_byte
        multiplicand_byte = multiply_by_two(multiplicand_byte)

        multiplier_byte = multiplier_byte >> 1

    return product_byte


# ------------------------------------------------------------- state layout

def convert_bytes_to_state_matrix(block_bytes: list) -> list:
    """Arrange 16 bytes into the 4x4 state, column by column."""
    validate_bytes(block_bytes, 16, 'block')

    state_matrix = []

    for row_index in range(4):
        current_row_bytes = []

        for column_index in range(4):
            byte_index = column_index * 4 + row_index
            current_row_bytes.append(block_bytes[byte_index])

        state_matrix.append(current_row_bytes)

    return state_matrix


def convert_state_matrix_to_bytes(state_matrix: list) -> list:
    """Flatten the 4x4 state back into 16 bytes, column by column."""
    validate_state_matrix(state_matrix)

    block_bytes = [0] * 16

    for row_index in range(4):
        for column_index in range(4):
            byte_index = column_index * 4 + row_index
            block_bytes[byte_index] = state_matrix[row_index][column_index]

    return block_bytes


# ----------------------------------------------------------- round steps

def add_round_key(state_matrix: list, round_key_matrix: list) -> list:
    """XOR the state with the round key — the only step using the secret."""
    validate_state_matrix(state_matrix)
    validate_state_matrix(round_key_matrix, name='round key')

    xored_state_matrix = []

    for row_index in range(4):
        current_row_bytes = []

        for column_index in range(4):
            current_row_bytes.append(
                state_matrix[row_index][column_index]
                ^ round_key_matrix[row_index][column_index]
            )

        xored_state_matrix.append(current_row_bytes)

    return xored_state_matrix


def sub_bytes(state_matrix: list) -> list:
    """Replace every byte via the S-box (confusion: nonlinearity)."""
    validate_state_matrix(state_matrix)

    substituted_state_matrix = []

    for row_index in range(4):
        current_row_bytes = []

        for column_index in range(4):
            current_row_bytes.append(
                S_BOX[state_matrix[row_index][column_index]]
            )

        substituted_state_matrix.append(current_row_bytes)

    return substituted_state_matrix


def shift_rows(state_matrix: list) -> list:
    """Rotate row N left by N (diffusion: spread bytes across columns)."""
    validate_state_matrix(state_matrix)

    shifted_state_matrix = []

    for row_index in range(4):
        current_row_bytes = (
            state_matrix[row_index][row_index:]
            + state_matrix[row_index][:row_index]
        )
        shifted_state_matrix.append(current_row_bytes)

    return shifted_state_matrix


def mix_single_column(column_bytes: list) -> list:
    """Mix one column so every output byte depends on all four inputs."""
    validate_bytes(column_bytes, 4, 'column')

    a0, a1, a2, a3 = column_bytes

    b0 = (
        multiply_in_gf256(a0, 2) ^
        multiply_in_gf256(a1, 3) ^
        a2 ^
        a3
    )

    b1 = (
        a0 ^
        multiply_in_gf256(a1, 2) ^
        multiply_in_gf256(a2, 3) ^
        a3
    )

    b2 = (
        a0 ^
        a1 ^
        multiply_in_gf256(a2, 2) ^
        multiply_in_gf256(a3, 3)
    )

    b3 = (
        multiply_in_gf256(a0, 3) ^
        a1 ^
        a2 ^
        multiply_in_gf256(a3, 2)
    )

    return [b0, b1, b2, b3]


def mix_columns(state_matrix: list) -> list:
    """Apply mix_single_column to all four columns (diffusion)."""
    validate_state_matrix(state_matrix)

    mixed_state_matrix = [
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]

    for column_index in range(4):
        current_column_bytes = [
            state_matrix[0][column_index],
            state_matrix[1][column_index],
            state_matrix[2][column_index],
            state_matrix[3][column_index],
        ]
        mixed_column_bytes = mix_single_column(current_column_bytes)
        for row_index in range(4):
            mixed_state_matrix[row_index][column_index] = mixed_column_bytes[row_index]

    return mixed_state_matrix


# --------------------------------------------------- inverse round steps

def inv_sub_bytes(state_matrix: list) -> list:
    """Undo sub_bytes via the inverse S-box."""
    validate_state_matrix(state_matrix)

    substituted_state_matrix = []

    for row_index in range(4):
        current_row_bytes = []

        for column_index in range(4):
            current_row_bytes.append(
                INV_S_BOX[state_matrix[row_index][column_index]]
            )

        substituted_state_matrix.append(current_row_bytes)

    return substituted_state_matrix


def inv_shift_rows(state_matrix: list) -> list:
    """Undo shift_rows: rotate row N right by N."""
    validate_state_matrix(state_matrix)

    shifted_state_matrix = []

    for row_index in range(4):
        current_row_bytes = (
            state_matrix[row_index][-row_index:]
            + state_matrix[row_index][:-row_index]
        )
        shifted_state_matrix.append(current_row_bytes)

    return shifted_state_matrix


def inv_mix_single_column(column_bytes: list) -> list:
    """Undo mix_single_column using the inverse matrix coefficients."""
    validate_bytes(column_bytes, 4, 'column')

    a0, a1, a2, a3 = column_bytes

    b0 = (
            multiply_in_gf256(0x0E, a0) ^
            multiply_in_gf256(0x0B, a1) ^
            multiply_in_gf256(0x0D, a2) ^
            multiply_in_gf256(0x09, a3)
    )

    b1 = (
            multiply_in_gf256(0x09, a0) ^
            multiply_in_gf256(0x0E, a1) ^
            multiply_in_gf256(0x0B, a2) ^
            multiply_in_gf256(0x0D, a3)
    )

    b2 = (
            multiply_in_gf256(0x0D, a0) ^
            multiply_in_gf256(0x09, a1) ^
            multiply_in_gf256(0x0E, a2) ^
            multiply_in_gf256(0x0B, a3)
    )

    b3 = (
            multiply_in_gf256(0x0B, a0) ^
            multiply_in_gf256(0x0D, a1) ^
            multiply_in_gf256(0x09, a2) ^
            multiply_in_gf256(0x0E, a3)
    )

    return [b0, b1, b2, b3]


def inv_mix_columns(state_matrix: list) -> list:
    """Undo mix_columns across all four columns."""
    validate_state_matrix(state_matrix)

    unmixed_state_matrix = [
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]

    for column_index in range(4):
        current_column_bytes = [
            state_matrix[0][column_index],
            state_matrix[1][column_index],
            state_matrix[2][column_index],
            state_matrix[3][column_index],
        ]
        inv_mixed_column_bytes = inv_mix_single_column(current_column_bytes)
        for row_index in range(4):
            unmixed_state_matrix[row_index][column_index] = inv_mixed_column_bytes[row_index]

    return unmixed_state_matrix


# ------------------------------------------------------------ key schedule

def rotate_word(word_bytes: list) -> list:
    """Rotate a 4-byte word left by one byte. (Called "RotWord" in the AES spec.)"""
    validate_bytes(word_bytes, 4, 'word')

    new_word_bytes = word_bytes[1:] + word_bytes[:1]

    return new_word_bytes


def substitute_word(word_bytes: list) -> list:
    """Pass each byte of a word through the S-box. (Called "SubWord" in the AES spec.)"""
    validate_bytes(word_bytes, 4, 'word')

    substituted_word_bytes = []

    for byte_value in word_bytes:
        substituted_word_bytes.append(S_BOX[byte_value])

    return substituted_word_bytes


def expand_key(key_bytes: list) -> list:
    """Expand the 16-byte key into 44 words. (Called "KeyExpansion" in the AES spec.)"""
    validate_bytes(key_bytes, 16, 'key')

    expanded_key_words = []

    # First 4 words are the key itself.
    for word_index in range(4):
        expanded_key_words.append(key_bytes[word_index * 4:(word_index + 1) * 4])

    for word_index in range(4, 44):
        working_word = expanded_key_words[word_index - 1][:]

        # Every 4th word gets the nonlinear core: rotate, substitute, add RCON.
        if word_index % 4 == 0:
            working_word = rotate_word(working_word)
            working_word = substitute_word(working_word)
            working_word[0] ^= RCON[word_index // 4]

        new_word_bytes = []

        # New word = word 4 back XOR working word.
        for byte_index in range(4):
            new_word_bytes.append(expanded_key_words[word_index - 4][byte_index] ^ working_word[byte_index])

        expanded_key_words.append(new_word_bytes)

    return expanded_key_words


def create_round_keys(expanded_key_words: list) -> list:
    """Group 44 words into eleven 4x4 round key matrices (column-major)."""
    if not isinstance(expanded_key_words, list):
        raise TypeError('expanded_key_words must be a list')

    if len(expanded_key_words) != 44:
        raise ValueError('expanded_key_words must be exactly 44 expanded_key_words')

    for word_bytes in expanded_key_words:
        validate_bytes(word_bytes, 4, 'word')

    round_keys = []

    for round_index in range(11):

        round_key_matrix = [
            [0, 0, 0, 0],
            [0, 0, 0, 0],
            [0, 0, 0, 0],
            [0, 0, 0, 0],
        ]

        for column_index in range(4):
            word_bytes = expanded_key_words[round_index * 4 + column_index]

            for row_index in range(4):
                round_key_matrix[row_index][column_index] = word_bytes[row_index]

        round_keys.append(round_key_matrix)

    return round_keys


# ------------------------------------------------------------- public API

def encrypt_block(plaintext_bytes: list, key_bytes: list) -> list:
    """Encrypt one 16-byte block with a 16-byte AES-128 key."""
    validate_bytes(plaintext_bytes, 16, 'plaintext')

    expanded_key_words = expand_key(key_bytes)

    round_keys = create_round_keys(expanded_key_words)

    state_matrix = convert_bytes_to_state_matrix(plaintext_bytes)

    # Whitening: mask the plaintext with key material before round 1.
    state_matrix = add_round_key(
        state_matrix,
        round_keys[0]
    )

    # Rounds 1-9: full rounds.
    for round_index in range(1, 10):
        state_matrix = sub_bytes(state_matrix)

        state_matrix = shift_rows(state_matrix)

        state_matrix = mix_columns(state_matrix)

        state_matrix = add_round_key(
            state_matrix,
            round_keys[round_index]
        )

    # Round 10: final round has no MixColumns.
    state_matrix = sub_bytes(state_matrix)

    state_matrix = shift_rows(state_matrix)

    state_matrix = add_round_key(
        state_matrix,
        round_keys[10]
    )

    ciphertext_bytes = convert_state_matrix_to_bytes(state_matrix)

    return ciphertext_bytes


def decrypt_block(ciphertext_bytes: list, key_bytes: list) -> list:
    """Decrypt one 16-byte block with a 16-byte AES-128 key."""
    validate_bytes(ciphertext_bytes, 16, 'ciphertext')

    state_matrix = convert_bytes_to_state_matrix(ciphertext_bytes)

    expanded_key_words = expand_key(key_bytes)

    round_keys = create_round_keys(expanded_key_words)

    # Undo the final round first.
    state_matrix = add_round_key(
        state_matrix,
        round_keys[10]
    )

    state_matrix = inv_shift_rows(state_matrix)

    state_matrix = inv_sub_bytes(state_matrix)

    # Rounds 9-1: inverse steps in reverse order.
    for round_index in range(9, 0, -1):

        state_matrix = add_round_key(
            state_matrix,
            round_keys[round_index]
        )

        state_matrix = inv_mix_columns(state_matrix)

        state_matrix = inv_shift_rows(state_matrix)

        state_matrix = inv_sub_bytes(state_matrix)

    # Undo the initial whitening.
    state_matrix = add_round_key(
        state_matrix,
        round_keys[0]
    )

    plaintext_bytes = convert_state_matrix_to_bytes(state_matrix)

    return plaintext_bytes
