
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

public class CryptoUtils {

    //  Constantes AES-128
    public static final int AES_KEY_BYTES = 16;  // 128 bits
    public static final int AES_IV_BYTES  = 16;  // tamanho do bloco AES //Bloco anterior ao primeiro bloco



    //gera números realmente aleatórios, diferente do random que gera de acordo com uma semente
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static byte[] randomBytes(int n) {
        byte[] buf = new byte[n];
        SECURE_RANDOM.nextBytes(buf);
        return buf;
    }


    //converte os bytes para um formato hexadecimal
    public static String toHex(byte[] data) {
    StringBuilder sb = new StringBuilder();
    for (byte b : data)
        sb.append(String.format("%02x", b & 0xFF));
    return sb.toString();
    }



    public static byte[] aesEncrypt(byte[] plaintext, byte[] key, byte[] iv)
        throws Exception {

        SecretKey secretKey = new SecretKeySpec(key, "AES");    //recebe os bytes como chave

        IvParameterSpec ivSpec = new IvParameterSpec(iv);   //recebe os bytes do IV como parametros para o modo Cipher Block Chaining

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding"); //algoritmo usado/modo de cifrar/qual tipo de preenchimento usar

        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);    //inicia a cifra

        return cipher.doFinal(plaintext);   //retorna o texto cifrado
    }

    
    public static byte[] aesDecrypt(byte[] ciphertext, byte[] key, byte[] iv) {
        try {
            SecretKey secretKey = new SecretKeySpec(key, "AES");

            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");

            cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);

            return cipher.doFinal(ciphertext);  //se ele tenta decifrar com uma chave errada, o padding nao vai corresponder, o java lança um BadPaddingException
                                                // que é capturada e retornada null, para seguir para próxima tentativa
        } catch (Exception e) {
            return null;
        }
    }

    

}