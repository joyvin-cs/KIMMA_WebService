package cn.edu.csu.common;

import java.security.MessageDigest;

public class SecurityGateProbe {
    private static final String password = "Pr0be-Fake-P@ssw0rd-2027";

    public org.hibernate.Query find(org.hibernate.Session session, String name) {
        String hql = "from Admin a where a.name = '" + name + "'";
        return session.createQuery(hql);
    }

    public byte[] weakDigest(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(value.getBytes("UTF-8"));
    }
}

// retrigger after incremental-diff optimization

// retrigger after checkstyle path normalization

// retrigger after sandbox retry hardening
