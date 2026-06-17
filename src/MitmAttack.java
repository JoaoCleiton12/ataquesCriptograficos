import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class MitmAttack {
    
    static KeyPair generateRSAKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair(); //gera o par de chaves RSA
    }


    static byte[] rsaEncrypt(byte[] data, PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        return cipher.doFinal(data);
    }


    static byte[] rsaDecrypt(byte[] data, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(data);
    }




    //semelhante a função do arquivo cryptoUtils, unica diferença é que nessa o IV é gerado e concatenado dentro da função de cifrar
    //é assim que é feito na vida real
    static byte[] aesEncrypt(byte[] plaintext, byte[] key) throws Exception {
        byte[] iv = CryptoUtils.randomBytes(CryptoUtils.AES_IV_BYTES);
        SecretKey secretKey = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);
        byte[] ciphertext = cipher.doFinal(plaintext);
        
        byte[] result = new byte[iv.length + ciphertext.length];    // Concatena IV + ciphertext num único array, pois o receptor precisa do IV para decifrar a mensagem
        System.arraycopy(iv, 0, result, 0, iv.length);
        System.arraycopy(ciphertext, 0, result, iv.length, ciphertext.length);
        return result;
    }

    //como o aesDescrypt do cruptoUtils retorna null em caso de erro (esperado no ataque de força bruta)
    //fiz essa outra versao com o throws exception para ver os erros (caso aconteça)
    static byte[] aesDecrypt(byte[] ivAndCiphertext, byte[] key) throws Exception {
        // Separa o IV do ciphertext
        byte[] iv = new byte[CryptoUtils.AES_IV_BYTES];
        byte[] ciphertext = new byte[ivAndCiphertext.length - CryptoUtils.AES_IV_BYTES];
        System.arraycopy(ivAndCiphertext, 0, iv, 0, iv.length);
        System.arraycopy(ivAndCiphertext, iv.length, ciphertext, 0, ciphertext.length);

        SecretKey secretKey = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);
        return cipher.doFinal(ciphertext);
    }


    public static void main(String[] args) throws Exception {

        System.out.println("\n*****************************************************");
        System.out.println("          ATAQUE MAN-IN-THE-MIDDLE — RSA + AES         ");
        System.out.println("*****************************************************\n");

        
        System.out.println("GERANDO CHAVES RSA\n");

        KeyPair aliceKeys   = generateRSAKeyPair();
        KeyPair bobKeys     = generateRSAKeyPair();
        KeyPair joseKeys = generateRSAKeyPair();

        System.out.println("[ALICE]   par de chaves RSA-2048 gerado.");
        System.out.println("[BOB]     par de chaves RSA-2048 gerado.");
        System.out.println("[JOSE] par de chaves RSA-2048 gerado.\n");


        // Troca de chaves públicas — Jose intercepta ─
        System.out.println("***FASE 1: TROCA DE CHAVES PÚBLICAS***\n");

        System.out.println("[ALICE]   envia chave pública RSA para Bob...");
        System.out.println("[JOSE] INTERCEPTOU a chave pública de Alice!");
        System.out.println("[JOSE] substitui pela sua própria chave pública.");
        System.out.println("[BOB]     recebeu chave pública — pensa que é de Alice.\n");

        // Bob recebe a chave de jose pensando ser de Alice
        PublicKey aliceKeyForBob = joseKeys.getPublic();

        System.out.println("[BOB]     envia chave pública RSA para Alice...");
        System.out.println("[JOSE] INTERCEPTOU a chave pública de Bob!");
        System.out.println("[JOSE] substitui pela sua própria chave pública.");
        System.out.println("[ALICE]   recebeu chave pública — pensa que é de Bob.\n");

        // Alice recebe a chave de Jose pensando ser de Bob
        PublicKey bobKeyForAlice = joseKeys.getPublic();

        //Alice envia mensagem para Bob
        System.out.println("***FASE 2: ALICE ENVIA MENSAGEM***\n");

        // Alice gera uma chave AES aleatória para cifrar a mensagem
        byte[] aliceAesKey = CryptoUtils.randomBytes(CryptoUtils.AES_KEY_BYTES);
        System.out.println("[ALICE]   chave AES gerada:     " + CryptoUtils.toHex(aliceAesKey));

        // Alice cifra a chave AES com a chave pública que ela pensa ser de Bob
        // Na verdade é a chave pública de Mallory
        byte[] encryptedAesKey = rsaEncrypt(aliceAesKey, bobKeyForAlice);
        System.out.println("[ALICE]   chave AES cifrada com RSA.");

        // Alice cifra a mensagem com a chave AES
        String aliceMessage = "Bob, transferir R$1000 para conta 12345.";
        byte[] encryptedMessage = aesEncrypt(aliceMessage.getBytes("UTF-8"), aliceAesKey);
        System.out.println("[ALICE]   mensagem cifrada com AES.");
        System.out.println("[ALICE]   enviando para Bob...\n");

        //Jose intercepta 
        System.out.println("***FASE 3: Jose INTERCEPTA***\n");

        // Jose decifra a chave AES com sua própria chave privada
        byte[] joseDecryptedAesKey = rsaDecrypt(encryptedAesKey, joseKeys.getPrivate());
        System.out.println("[JOSE] decifrou a chave AES:  " + CryptoUtils.toHex(joseDecryptedAesKey));

        // Jose decifra a mensagem com a chave AES
        byte[] joseDecryptedMessage = aesDecrypt(encryptedMessage, joseDecryptedAesKey);
        System.out.println("[JOSE] leu a mensagem:        \"" + new String(joseDecryptedMessage, "UTF-8") + "\"");

        // Jose modifica a mensagem
        String joseFakeMessage = "Bob, transferir R$1000 para conta 99999.";
        System.out.println("[JOSE] modificou mensagem:    \"" + joseFakeMessage + "\"");

        // Jose recifra com a chave pública real de Bob e envia
        byte[] joseEncryptedAesKey     = rsaEncrypt(joseDecryptedAesKey, bobKeys.getPublic());
        byte[] joseEncryptedMessage    = aesEncrypt(joseFakeMessage.getBytes("UTF-8"), joseDecryptedAesKey);
        System.out.println("[JOSE] recifrou e enviou para Bob.\n");


        //Bob recebe a mensagem ───────────────────────────────────
        System.out.println("***FASE 4: BOB RECEBE A MENSAGEM***\n");

        // Bob decifra a chave AES com sua chave privada
        byte[] bobDecryptedAesKey = rsaDecrypt(joseEncryptedAesKey, bobKeys.getPrivate());
        System.out.println("[BOB]     decifrou a chave AES:  " + CryptoUtils.toHex(bobDecryptedAesKey));

        // Bob decifra a mensagem com a chave AES
        byte[] bobDecryptedMessage = aesDecrypt(joseEncryptedMessage, bobDecryptedAesKey);
        System.out.println("[BOB]     recebeu a mensagem:    \"" + new String(bobDecryptedMessage, "UTF-8") + "\"");

        // ── 6. Resultado final ─────────────────────────────────────────
        System.out.println("******************************************************");
        System.out.println("               RESUMO DO ATAQUE MITM                  ");
        System.out.println("******************************************************\n");
        System.out.println("  Mensagem enviada por Alice:   \"" + aliceMessage + "\"");
        System.out.println("  Mensagem lida por José:       \"" + joseFakeMessage + "\"");
        System.out.println("  Mensagem recebida por Bob:    \"" + new String(bobDecryptedMessage, "UTF-8") + "\"\n");

    }

}
