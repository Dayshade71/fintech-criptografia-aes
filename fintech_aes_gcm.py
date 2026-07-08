# fintech_aes_gcm.py
# Implementacion de AES-GCM para proteger datos sensibles de FinTech Solutions.
# Autor: Samuel David Molina Prieto

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import time
import tracemalloc


def generar_clave():
    """
    Genera una clave AES de 256 bits.
    """
    return AESGCM.generate_key(bit_length=256)


def cifrar_dato(clave, texto_plano):
    """
    Cifra un dato sensible utilizando AES-GCM.
    """
    aesgcm = AESGCM(clave)
    nonce = os.urandom(12)
    datos = texto_plano.encode("utf-8")
    texto_cifrado = aesgcm.encrypt(nonce, datos, None)
    return nonce, texto_cifrado


def descifrar_dato(clave, nonce, texto_cifrado):
    """
    Descifra el dato y valida su integridad.
    """
    aesgcm = AESGCM(clave)
    texto_descifrado = aesgcm.decrypt(nonce, texto_cifrado, None)
    return texto_descifrado.decode("utf-8")


def prueba_basica():
    """
    Prueba principal de cifrado y descifrado.
    """
    clave = generar_clave()

    dato_financiero = "Cliente: Laura Perez | Tarjeta: 4111111111111111 | Monto: 850000 COP"

    print("===== PRUEBA DE CIFRADO AES-GCM =====")
    print("Dato original:")
    print(dato_financiero)

    nonce, texto_cifrado = cifrar_dato(clave, dato_financiero)

    print("\nTexto cifrado:")
    print(texto_cifrado)

    texto_recuperado = descifrar_dato(clave, nonce, texto_cifrado)

    print("\nTexto descifrado:")
    print(texto_recuperado)

    if dato_financiero == texto_recuperado:
        print("\nResultado: prueba exitosa. El dato fue recuperado correctamente.")
    else:
        print("\nResultado: error. El dato recuperado no coincide.")


def prueba_rendimiento():
    """
    Evalua el tiempo de ejecucion y el uso de memoria.
    """
    clave = generar_clave()
    dato = "Transaccion financiera sensible - Pago digital seguro" * 100
    iteraciones = 1000

    tracemalloc.start()
    inicio = time.perf_counter()

    for _ in range(iteraciones):
        nonce, texto_cifrado = cifrar_dato(clave, dato)
        descifrar_dato(clave, nonce, texto_cifrado)

    fin = time.perf_counter()

    memoria_actual, memoria_pico = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tiempo_total = fin - inicio

    print("\n===== PRUEBA DE RENDIMIENTO =====")
    print(f"Iteraciones realizadas: {iteraciones}")
    print(f"Tiempo total: {tiempo_total:.6f} segundos")
    print(f"Tiempo promedio por operacion: {tiempo_total / iteraciones:.8f} segundos")
    print(f"Memoria actual usada: {memoria_actual / 1024:.2f} KB")
    print(f"Pico de memoria usado: {memoria_pico / 1024:.2f} KB")


def prueba_integridad():
    """
    Valida que AES-GCM detecta alteraciones en el texto cifrado.
    """
    clave = generar_clave()
    dato = "Cuenta bancaria: 123456789 | Saldo: 2500000 COP"

    nonce, texto_cifrado = cifrar_dato(clave, dato)

    texto_alterado = bytearray(texto_cifrado)
    texto_alterado[0] = texto_alterado[0] ^ 1

    print("\n===== PRUEBA DE INTEGRIDAD =====")

    try:
        descifrar_dato(clave, nonce, bytes(texto_alterado))
        print("Error: el sistema no detecto la alteracion.")
    except Exception:
        print("Resultado: prueba exitosa. AES-GCM detecto que el dato fue alterado.")


if __name__ == "__main__":
    prueba_basica()
    prueba_rendimiento()
    prueba_integridad()
