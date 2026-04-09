from sage.crypto.mq.rijndael_gf import RijndaelGF
from matplotlib.image import imread, imsave
import matplotlib.pyplot as plt
import numpy as np
from numpy import random
from random import randint

ROZMIAR_BLOKU = 128
ROZMIAR_PODBLOKU = ROZMIAR_BLOKU // 4
ROZMIAR_BAJTU = ROZMIAR_BLOKU // 8

def podziel_na_bloki(hex_string):
    return [hex_string[i:i+ROZMIAR_PODBLOKU] for i in range(0, len(hex_string), ROZMIAR_PODBLOKU)]

def xor_hex(hexa, hexb):
    bajty_a = bytes.fromhex(hexa)
    bajty_b = bytes.fromhex(hexb)
    wynik = bytes(a ^^ b for a, b in zip(bajty_a, bajty_b))
    return wynik.hex()

def zaszyfruj_blok(aes, blok_hex, klucz_hex):
    return aes.encrypt(blok_hex, klucz_hex, format='hex')

def odszyfruj_blok(aes, blok_hex, klucz_hex):
    return aes.decrypt(blok_hex, klucz_hex, format='hex')

def ecb_szyfruj(aes, tekst_hex, klucz_hex):
    bloki = podziel_na_bloki(tekst_hex)
    szyfrogram = ''
    for blok in bloki:
        zaszyfrowany = zaszyfruj_blok(aes, blok, klucz_hex)
        szyfrogram += zaszyfrowany
    return szyfrogram

def ecb_odszyfruj(aes, szyfrogram_hex, klucz_hex):
    bloki = podziel_na_bloki(szyfrogram_hex)
    tekst = ''
    for blok in bloki:
        odszyfrowany = odszyfruj_blok(aes, blok, klucz_hex)
        tekst += odszyfrowany
    return tekst

def cbc_szyfruj(aes, tekst_hex, klucz_hex, iv_hex):
    bloki = podziel_na_bloki(tekst_hex)
    szyfrogram = ''
    poprzedni = iv_hex
    
    for blok in bloki:
        xored = xor_hex(blok, poprzedni)
        zaszyfrowany = zaszyfruj_blok(aes, xored, klucz_hex)
        szyfrogram += zaszyfrowany
        poprzedni = zaszyfrowany
    
    return szyfrogram

def cbc_odszyfruj(aes, szyfrogram_hex, klucz_hex, iv_hex):
    bloki = podziel_na_bloki(szyfrogram_hex)
    tekst = ''
    poprzedni = iv_hex
    
    for blok in bloki:
        odszyfrowany = odszyfruj_blok(aes, blok, klucz_hex)
        plain = xor_hex(odszyfrowany, poprzedni)
        tekst += plain
        poprzedni = blok
    
    return tekst

def cfb_szyfruj(aes, tekst_hex, klucz_hex, iv_hex):
    bloki = podziel_na_bloki(tekst_hex)
    szyfrogram = ''
    poprzedni_szyfrogram = iv_hex
    
    for blok in bloki:
        zaszyfrowany_iv = zaszyfruj_blok(aes, poprzedni_szyfrogram, klucz_hex)
        cipher = xor_hex(zaszyfrowany_iv, blok)
        szyfrogram += cipher
        poprzedni_szyfrogram = cipher
    
    return szyfrogram

def cfb_odszyfruj(aes, szyfrogram_hex, klucz_hex, iv_hex):
    bloki = podziel_na_bloki(szyfrogram_hex)
    tekst = ''
    poprzedni_szyfrogram = iv_hex
    
    for blok in bloki:
        zaszyfrowany_iv = zaszyfruj_blok(aes, poprzedni_szyfrogram, klucz_hex)
        plain = xor_hex(zaszyfrowany_iv, blok)
        tekst += plain
        poprzedni_szyfrogram = blok
    
    return tekst

def ofb_szyfruj(aes, tekst_hex, klucz_hex, iv_hex):
    bloki = podziel_na_bloki(tekst_hex)
    szyfrogram = ''
    poprzedni_wyjscie = iv_hex
    
    for blok in bloki:
        zaszyfrowane_wyjscie = zaszyfruj_blok(aes, poprzedni_wyjscie, klucz_hex)
        cipher = xor_hex(zaszyfrowane_wyjscie, blok)
        szyfrogram += cipher
        poprzedni_wyjscie = zaszyfrowane_wyjscie
    
    return szyfrogram

def ofb_odszyfruj(aes, szyfrogram_hex, klucz_hex, iv_hex):
    bloki = podziel_na_bloki(szyfrogram_hex)
    tekst = ''
    poprzedni_wyjscie = iv_hex
    
    for blok in bloki:
        zaszyfrowane_wyjscie = zaszyfruj_blok(aes, poprzedni_wyjscie, klucz_hex)
        plain = xor_hex(zaszyfrowane_wyjscie, blok)
        tekst += plain
        poprzedni_wyjscie = zaszyfrowane_wyjscie
    
    return tekst

def kanal_bsc(miara, blad=0.95):
    szum = random.binomial(n=1, p=1-blad, size=len(miara))
    przeslona_wiadomosc = ""
    for i in range(len(miara)):
        if szum[i] == 1:
            przeslona_wiadomosc += format(randint(0, 15), '01x')
        else:
            przeslona_wiadomosc += miara[i]
    return przeslona_wiadomosc

def sprawdz_zgodnosc(oryginal, przeslona):
    licznik = 0
    min_dlugosc = min(len(oryginal), len(przeslona))
    for i in range(min_dlugosc):
        if oryginal[i] == przeslona[i]:
            licznik += 1
    return licznik / len(oryginal)

def wczytaj_obraz(sciezka):
    obraz = np.copy(imread(sciezka))
    if not obraz.flags['WRITEABLE']:
        raise NameError('Obraz nie jest zapisywalny')
    
    czerwony, zielony, niebieski = [], [], []
    wysokosc, szerokosc, _ = obraz.shape
    for i in range(wysokosc):
        for j in range(szerokosc):
            czerwony.append(obraz[i, j, 0])
            zielony.append(obraz[i, j, 1])
            niebieski.append(obraz[i, j, 2])
    czerwony_str, zielony_str, niebieski_str = "", "", ""
    for i in range(len(czerwony)):
        czerwony_str += format(czerwony[i], "02x")
        zielony_str += format(zielony[i], "02x")
        niebieski_str += format(niebieski[i], "02x")
    return wysokosc, szerokosc, czerwony_str, zielony_str, niebieski_str

def zapisz_obraz(sciezka, prefix, czerwony_str, zielony_str, niebieski_str, pokaz=True):
    obraz = np.copy(imread(sciezka))
    wysokosc, szerokosc, _ = obraz.shape
    if not obraz.flags['WRITEABLE']:
        raise NameError('Obraz nie jest zapisywalny')
        
    czerwony, zielony, niebieski = [], [], []
    for i in range(0, len(czerwony_str), 2):
        czerwony.append(int(czerwony_str[i:i+2], 16))
        zielony.append(int(zielony_str[i:i+2], 16))
        niebieski.append(int(niebieski_str[i:i+2], 16))
        
    for i in range(wysokosc):
        for j in range(szerokosc):
            idx = i * szerokosc + j
            obraz[i, j, 0] = czerwony[idx]
            obraz[i, j, 1] = zielony[idx]
            obraz[i, j, 2] = niebieski[idx]
            
    if pokaz:
        plt.imshow(obraz)
    else:
        imsave(prefix + sciezka, obraz)
    
    return obraz

def zadanie1():
    print("Zadanie 1:")
    
    aes = RijndaelGF(4, ROZMIAR_BLOKU//32)
    klucz = "abcdef1234567890abcdef1234567890"
    wektor_inicjalizacyjny = "fedcba9876543210fedcba9876543210"
    wiadomosc = 'DmytroStefko1234'
    wiadomosc_hex = wiadomosc.encode('ascii').hex()
    
    print("\nTryb ECB:")
    ecb_szyfrogram = ecb_szyfruj(aes, wiadomosc_hex, klucz)
    print("Szyfrogram ECB:", ecb_szyfrogram)
    ecb_zaszumiony = kanal_bsc(ecb_szyfrogram, blad=0.95)
    print("Zgodność przed deszyfrowaniem:", sprawdz_zgodnosc(ecb_szyfrogram, ecb_zaszumiony))
    ecb_odszyfrowany = ecb_odszyfruj(aes, ecb_zaszumiony, klucz)
    ecb_plain = bytes.fromhex(ecb_odszyfrowany).decode('ascii', errors='replace')
    print("Odszyfrowana wiadomość:", ecb_plain)
    print("Zgodność po deszyfrowaniu:", sprawdz_zgodnosc(wiadomosc_hex, ecb_odszyfrowany))
    
    print("\nTryb CBC:")
    cbc_szyfrogram = cbc_szyfruj(aes, wiadomosc_hex, klucz, wektor_inicjalizacyjny)
    print("Szyfrogram CBC:", cbc_szyfrogram)
    cbc_zaszumiony = kanal_bsc(cbc_szyfrogram, blad=0.95)
    print("Zgodność przed deszyfrowaniem:", sprawdz_zgodnosc(cbc_szyfrogram, cbc_zaszumiony))
    cbc_odszyfrowany = cbc_odszyfruj(aes, cbc_zaszumiony, klucz, wektor_inicjalizacyjny)
    cbc_plain = bytes.fromhex(cbc_odszyfrowany).decode('ascii', errors='replace')
    print("Odszyfrowana wiadomość:", cbc_plain)
    print("Zgodność po deszyfrowaniu:", sprawdz_zgodnosc(wiadomosc_hex, cbc_odszyfrowany))
    
    print("\nTryb CFB:")
    cfb_szyfrogram = cfb_szyfruj(aes, wiadomosc_hex, klucz, wektor_inicjalizacyjny)
    print("Szyfrogram CFB:", cfb_szyfrogram)
    cfb_zaszumiony = kanal_bsc(cfb_szyfrogram, blad=0.95)
    print("Zgodność przed deszyfrowaniem:", sprawdz_zgodnosc(cfb_szyfrogram, cfb_zaszumiony))
    cfb_odszyfrowany = cfb_odszyfruj(aes, cfb_zaszumiony, klucz, wektor_inicjalizacyjny)
    cfb_plain = bytes.fromhex(cfb_odszyfrowany).decode('ascii', errors='replace')
    print("Odszyfrowana wiadomość:", cfb_plain)
    print("Zgodność po deszyfrowaniu:", sprawdz_zgodnosc(wiadomosc_hex, cfb_odszyfrowany))
    
    print("\nTryb OFB:")
    ofb_szyfrogram = ofb_szyfruj(aes, wiadomosc_hex, klucz, wektor_inicjalizacyjny)
    print("Szyfrogram OFB:", ofb_szyfrogram)
    ofb_zaszumiony = kanal_bsc(ofb_szyfrogram, blad=0.95)
    print("Zgodność przed deszyfrowaniem:", sprawdz_zgodnosc(ofb_szyfrogram, ofb_zaszumiony))
    ofb_odszyfrowany = ofb_odszyfruj(aes, ofb_zaszumiony, klucz, wektor_inicjalizacyjny)
    ofb_plain = bytes.fromhex(ofb_odszyfrowany).decode('ascii', errors='replace')
    print("Odszyfrowana wiadomość:", ofb_plain)
    print("Zgodność po deszyfrowaniu:", sprawdz_zgodnosc(wiadomosc_hex, ofb_odszyfrowany))
    
def zadanie2(sciezka_obrazu):
    print("\nZadanie 2:")
    
    aes = RijndaelGF(4, ROZMIAR_BLOKU//32)
    klucz = "abcdef1234567890abcdef1234567890"
    wektor_inicjalizacyjny = "fedcba9876543210fedcba9876543210"
    
    wysokosc, szerokosc, czerwony_str, zielony_str, niebieski_str = wczytaj_obraz(sciezka_obrazu)
    print(f"Załadowano obraz: {wysokosc}x{szerokosc} pikseli")
    
    print("Szyfrowanie ECB")
    ecb_czerwony = ecb_szyfruj(aes, czerwony_str, klucz)
    ecb_zielony = ecb_szyfruj(aes, zielony_str, klucz)
    ecb_niebieski = ecb_szyfruj(aes, niebieski_str, klucz)
    zapisz_obraz(sciezka_obrazu, "ecb_", ecb_czerwony, ecb_zielony, ecb_niebieski, pokaz=False)
    print("Zapisano ECB jako ecb_" + sciezka_obrazu)
    
    print("Szyfrowanie CBC")
    cbc_czerwony = cbc_szyfruj(aes, czerwony_str, klucz, wektor_inicjalizacyjny)
    cbc_zielony = cbc_szyfruj(aes, zielony_str, klucz, wektor_inicjalizacyjny)
    cbc_niebieski = cbc_szyfruj(aes, niebieski_str, klucz, wektor_inicjalizacyjny)
    zapisz_obraz(sciezka_obrazu, "cbc_", cbc_czerwony, cbc_zielony, cbc_niebieski, pokaz=False)
    print("Zapisano jako cbc_" + sciezka_obrazu)
    
    print("Szyfrowanie CFB")
    cfb_czerwony = cfb_szyfruj(aes, czerwony_str, klucz, wektor_inicjalizacyjny)
    cfb_zielony = cfb_szyfruj(aes, zielony_str, klucz, wektor_inicjalizacyjny)
    cfb_niebieski = cfb_szyfruj(aes, niebieski_str, klucz, wektor_inicjalizacyjny)
    zapisz_obraz(sciezka_obrazu, "cfb_", cfb_czerwony, cfb_zielony, cfb_niebieski, pokaz=False)
    print("Zapisano jako cfb_" + sciezka_obrazu)
    
    print("Szyfrowanie OFB")
    ofb_czerwony = ofb_szyfruj(aes, czerwony_str, klucz, wektor_inicjalizacyjny)
    ofb_zielony = ofb_szyfruj(aes, zielony_str, klucz, wektor_inicjalizacyjny)
    ofb_niebieski = ofb_szyfruj(aes, niebieski_str, klucz, wektor_inicjalizacyjny)
    zapisz_obraz(sciezka_obrazu, "ofb_", ofb_czerwony, ofb_zielony, ofb_niebieski, pokaz=False)
    print("Zapisano jako ofb_" + sciezka_obrazu)

zadanie1()  
#sciezka_obrazu = "test.jpg"
#zadanie2(sciezka_obrazu)



#wnioski:
#tryby ECB i CBC są bardzo wrażliwe na zmiany, nawet drobna modyfikacja (np. jeden znak) powoduje, że odszyfrowana wiadomość staje się całkowicie nieczytelna.
#tryby CFB i OFB są bardziej odporne na lokalne zakłócenia, błąd nie propaguje się dalej, dzięki czemu większa część wiadomości pozostaje poprawna.
#w trybie OFB zauważalne jest zachowanie ogólnej struktury obrazu, choć dane są zaszyfrowane, kształty i kontury pozostają widoczne, co #stanowi poważne zagrożenie bezpieczeństwa. I na ECB, troche coś widać
#tryby CBC, CFB skutecznie maskują zawartość, zaszyfrowany obraz wygląda jak losowy szum, bez żadnych możliwych do rozpoznania wzorców.