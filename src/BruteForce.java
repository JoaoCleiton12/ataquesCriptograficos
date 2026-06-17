public class BruteForce {
    static final int VARIABLE_BYTES = 3;    //quantidade de bytes que o atacante vai variar para tentar descobrir a chave total
    static final String PLAINTEXT_SECRET = "Senha: Abc@12345";  //Mensagem cifrada
    static final String KNOWN_PREFIX = "Senha:";    //A informação que o atacante conhece, tipo um cabeçalho


    //usada para mostrar a barra visual de tentativas
    static void printProgress(long current, long total, long keysPerSec) {
        int width = 30;
        double ratio = (double) current / total;
        int filled = (int) (ratio * width);

        StringBuilder bar = new StringBuilder("[");
        for (int i = 0; i < width; i++)
            bar.append(i < filled ? "█" : "░");
        bar.append("]");

        System.out.printf("\r%s %5.1f%% (%d/%d) %d chaves/s  ",bar, ratio * 100, current, total, keysPerSec);
    }

    public static void main(String[] args) throws Exception {

        System.out.println("**********ATAQUE DE FORÇA BRUTA — AES-128**********");

        // Gerar chave alvo aleatória
        byte[] targetKey = CryptoUtils.randomBytes(CryptoUtils.AES_KEY_BYTES);
        byte[] iv = CryptoUtils.randomBytes(CryptoUtils.AES_IV_BYTES);

        byte[] knownPrefix = new byte[CryptoUtils.AES_KEY_BYTES - VARIABLE_BYTES];  //extrai a parte conhecida pelo atacante
        System.arraycopy(targetKey, 0, knownPrefix, 0, knownPrefix.length);

        System.out.println("Chave alvo gerada:  " + CryptoUtils.toHex(targetKey));
        System.out.println("Prefixo conhecido:  " + CryptoUtils.toHex(knownPrefix) + " + ?? ?? ??");
        System.out.println("IV (público):       " + CryptoUtils.toHex(iv));
        System.out.println("Plaintext secreto:  \"" + PLAINTEXT_SECRET + "\"\n");


        //Cifrar com a chave alvo
        byte[] plainBytes = PLAINTEXT_SECRET.getBytes("UTF-8"); //converte o texto para bytes
        byte[] ciphertext = CryptoUtils.aesEncrypt(plainBytes, targetKey, iv);  //simula a mensagem cifrada interceptada pelo atacante

        System.out.println("Ciphertext (hex):   " + CryptoUtils.toHex(ciphertext));
        System.out.println("Tamanho:            " + ciphertext.length + " bytes\n");


        //Calcular espaço de busca
        long searchSpace = 1;

        //cada byte tem 256 valores, se variable_bytes for 3 = 256*256*256
        for (int i = 0; i < VARIABLE_BYTES; i++) 
            searchSpace *= 256;

        System.out.println("[ATAQUE] Bytes variáveis:   " + VARIABLE_BYTES);
        System.out.println("[ATAQUE] Espaço de busca:   " + searchSpace + " chaves");
        System.out.println("[ATAQUE] Iniciando busca...\n");


        //Loop de força bruta 
        byte[] candidateKey = new byte[CryptoUtils.AES_KEY_BYTES];  //começa com o prefixo (13 bytes conhecidos)
        System.arraycopy(knownPrefix, 0, candidateKey, 0, knownPrefix.length);

        long   attempts  = 0;
        boolean found    = false;
        byte[]  decrypted = null;

        long tStart    = System.nanoTime();
        long tLastTick = tStart;

        
        for (long comb = 0; comb < searchSpace && !found; comb++) {

            long tmp = comb;
            //converte o numero da combinação atual nos bytes variáveis da chave (3 nesse caso)
            for (int b = CryptoUtils.AES_KEY_BYTES - 1; b >= CryptoUtils.AES_KEY_BYTES - VARIABLE_BYTES; b--) {
                candidateKey[b] = (byte)(tmp & 0xFF);   //pega os 8 bits mais a direita (menos significativos)
                /*
                exemplo: 00000000 00000010 10111100 = 700
                    byte da direita:  10111100 = 188
                    byte do meio:     00000010 = 2
                    byte da esquerda: 00000000 = 0
                */
                tmp >>= 8;
            }

            attempts++;

            byte[] result = CryptoUtils.aesDecrypt(ciphertext, candidateKey, iv);

            //verifica se o padding é válido (!= null)
            if (result != null) {
                String plain = new String(result, "UTF-8");
                //verifica se o prefixo começa como o atacante espera (senha:)
                if (plain.startsWith(KNOWN_PREFIX)) {
                    found     = true;
                    decrypted = result;
                    break;
                }
            }

            if (attempts % 5000 == 0) {
                long now    = System.nanoTime();
                double secs = (now - tLastTick) / 1_000_000_000.0;
                long rate   = secs > 0 ? (long)(5000.0 / secs) : 0;
                tLastTick   = now;
                printProgress(attempts, searchSpace, rate);
            }
        }

        //Resultado 
        double totalSecs = (System.nanoTime() - tStart) / 1_000_000_000.0;  //converte para segundos

        System.out.println("\n");

        if (found) {
            String recovered = new String(decrypted, "UTF-8");
            long avgRate     = (long)(attempts / totalSecs);    //calcula a velocidade média do ataque

            System.out.println("*******************************************************");
            System.out.println("                   CHAVE ENCONTRADA!                   ");
            System.out.println("*******************************************************");
            System.out.println("  Chave encontrada:  " + CryptoUtils.toHex(candidateKey));
            System.out.println("  Chave real:        " + CryptoUtils.toHex(targetKey));
            System.out.println("  Plaintext:         \"" + recovered + "\"\n");
            System.out.println("  Tentativas:        " + attempts + " / " + searchSpace);
            System.out.printf ("  Tempo:             %.4f segundos%n", totalSecs);
            System.out.println("  Velocidade média:  " + avgRate + " chaves/segundo\n");

            System.out.println("-----------------------------------------------------");
            System.out.println("  ANÁLISE: Para o AES-128 completo (2^128 chaves),");
            double years = (Math.pow(2, 128) / avgRate) / (365.25 * 24 * 3600);
            System.out.printf ("  com esta velocidade levaria ~%.2e anos.%n", years);
            System.out.println("-----------------------------------------------------");

        } else {
            System.out.println("[FALHA] Nenhuma chave encontrada no espaço de busca.");
        }

    }

}
