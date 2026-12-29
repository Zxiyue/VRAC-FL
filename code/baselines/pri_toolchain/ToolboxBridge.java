import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import paillierp.*;
import paillierp.key.*;

/** Thin adapter: all cryptographic operations delegated to the unmodified Toolbox. */
public final class ToolboxBridge {
    static final SecureRandom RNG = new SecureRandom();
    static void require(boolean b) { if (!b) throw new IllegalArgumentException("invalid request"); }
    static BigInteger bi(String s) { return new BigInteger(s); }
    // Bridge-only bootstrap format. The original Toolbox byte codecs are broken.
    // Files are transient, in smoke.py's private directory (umask 077).
    static void save(Path p, List<String> fields) throws IOException {
        Files.write(p, fields, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }
    static void savePublic(Path p, BigInteger n) throws IOException {
        save(p, Arrays.asList("PUBLIC-v1", n.toString()));
    }
    static void saveOrdinary(Path p, PaillierPrivateKey k) throws IOException {
        save(p, Arrays.asList("A-v1", k.getN().toString(), k.getD().toString()));
    }
    static void saveThreshold(Path p, PaillierPrivateThresholdKey k) throws IOException {
        List<String> fields = new ArrayList<>(Arrays.asList("B-v1",
            k.getN().toString(), Integer.toString(k.getL()), Integer.toString(k.getW()),
            k.getV().toString(), k.getCombineSharesConstant().toString(),
            Integer.toString(k.getID()), k.getSi().toString()));
        for (BigInteger value : k.getVi()) fields.add(value.toString());
        save(p, fields);
    }
    static BigInteger positive(String s) {
        BigInteger n=bi(s); require(n.signum()>0); return n;
    }
    static PaillierPrivateThresholdKey loadThreshold(List<String> key) {
        require(key.size()>=8 && key.get(0).equals("B-v1"));
        BigInteger n=positive(key.get(1));
        int l=Integer.parseInt(key.get(2)), w=Integer.parseInt(key.get(3));
        int id=Integer.parseInt(key.get(6));
        require(l>=1 && w>=1 && w<=l && id>=1 && id<=l && key.size()==8+l);
        BigInteger v=positive(key.get(4)), constant=positive(key.get(5)), si=bi(key.get(7));
        require(si.signum()>=0);
        BigInteger[] vi=new BigInteger[l];
        for(int i=0;i<l;i++) vi[i]=positive(key.get(8+i));
        // Preserve original KeyGen values, including its precomputed combine constant.
        return new PaillierPrivateThresholdKey(n,l,constant,w,v,vi,si,id,RNG.nextLong());
    }
    static void generate(String[] args) throws Exception {
        require(args.length == 6);
        String mode=args[1]; int bits=Integer.parseInt(args[2]), n=Integer.parseInt(args[3]), t=Integer.parseInt(args[4]);
        require(bits>=256 && bits%2==0 && n>=1 && t>=1 && t<=n);
        Path dir=Path.of(args[5]); Files.createDirectory(dir);
        // Original KeyGen stdout is suppressed in main.
        if (mode.equals("B")) {
            PaillierPrivateThresholdKey[] keys;
            do { keys=KeyGen.PaillierThresholdKey(bits/2,n,t,RNG.nextLong()); }
            while(keys[0].getN().bitLength()!=bits);
            savePublic(dir.resolve("public.bin"),keys[0].getN());
            for (PaillierPrivateThresholdKey k: keys)
                saveThreshold(dir.resolve("client-"+k.getID()+".bin"),k);
        } else {
            require(mode.equals("A"));
            PaillierPrivateKey key;
            do { key=KeyGen.PaillierKey(bits/2,RNG.nextLong()); }
            while(key.getN().bitLength()!=bits);
            savePublic(dir.resolve("public.bin"),key.getN());
            for(int i=1;i<=n;i++) saveOrdinary(dir.resolve("client-"+i+".bin"),key);
        }
    }
    static void serve(String[] args) throws Exception {
        require(args.length==3);
        String role=args[1]; List<String> key=Files.readAllLines(Path.of(args[2]));
        AbstractPaillier box;
        PaillierThreshold threshold=null;
        PaillierPrivateThresholdKey shareKey=null;
        if(role.equals("A")) {
            require(key.size()==3 && key.get(0).equals("A-v1"));
            box=new Paillier(new PaillierPrivateKey(positive(key.get(1)),positive(key.get(2)),RNG.nextLong()));
        } else if(role.equals("B")) {
            shareKey=loadThreshold(key);
            threshold=new PaillierThreshold(shareKey); box=threshold;
        } else {
            require(role.equals("public") && key.size()==2 && key.get(0).equals("PUBLIC-v1"));
            box=new Paillier(new PaillierKey(positive(key.get(1)),RNG.nextLong()));
        }
        BigInteger modulus=box.getPublicKey().getN();
        BufferedReader in=new BufferedReader(new InputStreamReader(System.in));
        System.out.println("READY "+box.getPublicKey().getN());
        for(String line;(line=in.readLine())!=null;) {
            try {
                String[] v=line.split(" ");
                BigInteger result;
                switch(v[0]) {
                    case "ENC":
                        require(v.length==2);
                        BigInteger randomizer;
                        do { randomizer=new BigInteger(modulus.bitLength(),RNG); }
                        while(randomizer.signum()==0 || randomizer.compareTo(modulus)>=0
                              || !randomizer.gcd(modulus).equals(BigInteger.ONE));
                        result=box.encrypt(bi(v[1]),randomizer); break;
                    case "MUL": require(v.length==3); result=box.multiply(bi(v[1]),bi(v[2])); break;
                    case "ADD": require(v.length==3); result=box.add(bi(v[1]),bi(v[2])); break;
                    case "DEC": require(v.length==2 && role.equals("A")); result=((Paillier)box).decrypt(bi(v[1])); break;
                    case "SHARE":
                        require(v.length==2 && threshold!=null);
                        PartialDecryption p=threshold.decrypt(bi(v[1]));
                        System.out.println("OK "+p.getID()+":"+p.getDecryptedValue());
                        continue;
                    case "COMBINE":
                        require(threshold!=null && v.length-1>=shareKey.getW() && v.length-1<=shareKey.getL());
                        PartialDecryption[] shares=new PartialDecryption[v.length-1];
                        Set<Integer> ids=new HashSet<>();
                        for(int i=1;i<v.length;i++) {
                            String[] pair=v[i].split(":"); require(pair.length==2);
                            int id=Integer.parseInt(pair[0]);
                            BigInteger val=bi(pair[1]);
                            require(id>=1 && id<=shareKey.getL() && ids.add(id)
                                && val.signum()>0 && val.compareTo(shareKey.getN().pow(2))<0
                                && val.gcd(shareKey.getN()).equals(BigInteger.ONE));
                            shares[i-1]=new PartialDecryption(val,id);
                        }
                        result=threshold.combineShares(shares); break;
                    default: throw new IllegalArgumentException("unknown operation");
                }
                System.out.println("OK "+result);
            } catch (Exception e) { System.out.println("ERR "+e.getClass().getSimpleName()); }
        }
    }
    public static void main(String[] args) throws Exception {
        require(args.length>0);
        if(args[0].equals("keygen")) {
            // Legacy KeyGen has diagnostic print statements including secret material.
            // Suppress stdout only; do not alter the JAR or its algorithms.
            PrintStream original=System.out;
            try(PrintStream sink=new PrintStream(OutputStream.nullOutputStream())) {
                System.setOut(sink);
                generate(args);
            } finally { System.setOut(original); }
        } else { require(args[0].equals("serve")); serve(args); }
    }
}
